/* ipfrag — fragmente ou réassemble les datagrammes IPv4 d'un fichier pcap. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addr.h"
#include "eth.h"
#include "frag.h"
#include "ipv4.h"
#include "opt.h"
#include "pcap.h"
#include "util.h"

typedef struct {
    pcap_writer_t w;
    int open;
    int err;
    unsigned out;
    uint8_t eth[ETH_VLAN_HLEN];
    size_t ethlen;
    uint32_t sec, usec;
} io_t;

static void write_frame(io_t *io, const uint8_t *data, size_t len)
{
    io->out++;
    if (io->open && pcap_write(&io->w, io->sec, io->usec, data, len) != PCAP_OK)
        io->err = 1;
}

static int emit_ip(void *ctx, const uint8_t *pkt, size_t len)
{
    static uint8_t frame[ETH_VLAN_HLEN + IP4_MAX_LEN];
    io_t *io = ctx;
    size_t n;
    memcpy(frame, io->eth, io->ethlen);
    memcpy(frame + io->ethlen, pkt, len);
    n = eth_pad(frame, io->ethlen + len, sizeof frame);
    write_frame(io, frame, n);
    return 0;
}

static void on_timeout(void *ctx, ip4_t src, ip4_t dst, uint16_t id, const uint8_t *first, size_t len)
{
    char a[IP4_STRLEN], b[IP4_STRLEN];
    (void)ctx;
    (void)len;
    ip4_format(src, a);
    ip4_format(dst, b);
    printf("timeout id %u %s > %s%s\n", id, a, b, first ? "" : " (first fragment missing)");
}

static void usage(void)
{
    fputs("usage: ipfrag -m MTU [-o OUT.pcap] INPUT.pcap\n"
          "       ipfrag -r [-t TIMEOUT] [-o OUT.pcap] INPUT.pcap\n",
          stderr);
}

int main(int argc, char **argv)
{
    static reasm_t ra;
    static uint8_t whole[IP4_MAX_LEN];
    io_t io;
    opt_t op;
    pcap_reader_t r;
    pcap_pkt_t pkt;
    const char *outpath = NULL;
    long mtu = 0;
    uint64_t timeout = REASM_DEFAULT_TIMEOUT;
    int reassemble = 0, c, rc;
    unsigned in = 0;

    memset(&io, 0, sizeof io);
    opt_init(&op, argc, argv);
    while ((c = opt_next(&op, "m:rt:o:")) != -1) {
        switch (c) {
        case 'm':
            if (parse_long(op.arg, &mtu, 1, 65535) != 0) {
                fprintf(stderr, "ipfrag: bad MTU '%s'\n", op.arg);
                return 1;
            }
            break;
        case 'r':
            reassemble = 1;
            break;
        case 't':
            if (parse_time(op.arg, &timeout) != 0 || timeout == 0) {
                fprintf(stderr, "ipfrag: bad timeout '%s'\n", op.arg);
                return 1;
            }
            break;
        case 'o':
            outpath = op.arg;
            break;
        case ':':
            fprintf(stderr, "ipfrag: option -%c requires an argument\n", op.opt);
            usage();
            return 1;
        default:
            fprintf(stderr, "ipfrag: unknown option -%c\n", op.opt);
            usage();
            return 1;
        }
    }
    if (op.ind != argc - 1 || (reassemble ? mtu != 0 : mtu == 0)) {
        usage();
        return 1;
    }
    rc = pcap_open_read(&r, argv[op.ind]);
    if (rc != PCAP_OK) {
        fprintf(stderr, "ipfrag: %s: %s\n", argv[op.ind], pcap_strerror(rc));
        return 2;
    }
    if (r.linktype != PCAP_LINKTYPE_ETHERNET) {
        fprintf(stderr, "ipfrag: %s: unsupported link type %u\n", argv[op.ind], r.linktype);
        pcap_close_read(&r);
        return 2;
    }
    if (outpath) {
        if (pcap_open_write(&io.w, outpath, 65535, PCAP_LINKTYPE_ETHERNET) != PCAP_OK) {
            fprintf(stderr, "ipfrag: cannot write '%s'\n", outpath);
            pcap_close_read(&r);
            return 2;
        }
        io.open = 1;
    }
    reasm_init(&ra, timeout);

    while ((rc = pcap_next(&r, &pkt)) == 1) {
        eth_hdr_t e;
        ip4_hdr_t h;
        const uint8_t *ip;
        size_t iplen;
        uint64_t now = (uint64_t)pkt.ts_sec * 1000000ULL + pkt.ts_usec;
        char a[IP4_STRLEN], b[IP4_STRLEN];

        in++;
        io.sec = pkt.ts_sec;
        io.usec = pkt.ts_usec;
        if (reassemble)
            reasm_expire(&ra, now, on_timeout, NULL);
        if (eth_parse(pkt.data, pkt.caplen, &e) != 0 || e.type != ETHERTYPE_IPV4 ||
            ip4_parse(pkt.data + e.hlen, pkt.caplen - e.hlen, &h, 0) != IP4_OK) {
            printf("#%u not IPv4, passed\n", in);
            write_frame(&io, pkt.data, pkt.caplen);
            continue;
        }
        memcpy(io.eth, pkt.data, e.hlen);
        io.ethlen = e.hlen;
        ip = pkt.data + e.hlen;
        iplen = h.total_len;
        ip4_format(h.src, a);
        ip4_format(h.dst, b);
        if (!reassemble) {
            rc = ip4_fragment(ip, iplen, (size_t)mtu, emit_ip, &io);
            if (rc < 0)
                printf("#%u %s > %s id %u len %zu -> error: %s\n", in, a, b, h.id, iplen, frag_strerror(rc));
            else if (rc == 1)
                printf("#%u %s > %s id %u len %zu -> unchanged\n", in, a, b, h.id, iplen);
            else
                printf("#%u %s > %s id %u len %zu -> %d fragments\n", in, a, b, h.id, iplen, rc);
            continue;
        }
        if (!ip4_is_fragment(&h)) {
            printf("#%u %s > %s id %u not a fragment, passed\n", in, a, b, h.id);
            emit_ip(&io, ip, iplen);
            continue;
        }
        {
            size_t wlen = 0;
            rc = reasm_input(&ra, ip, iplen, now, whole, sizeof whole, &wlen);
            printf("#%u %s > %s id %u off %zu len %zu%s", in, a, b, h.id, ip4_frag_offset(&h),
                   iplen - (size_t)h.ihl * 4, (h.frag & IP4_MF) ? " +" : "");
            if (rc == REASM_DONE) {
                printf(" -> complete, %zu bytes\n", wlen);
                emit_ip(&io, whole, wlen);
            } else if (rc == REASM_PENDING) {
                printf(" -> pending\n");
            } else {
                printf(" -> error: %s\n", reasm_strerror(rc));
            }
        }
    }
    if (rc < 0) {
        fflush(stdout);
        fprintf(stderr, "ipfrag: %s: %s\n", argv[op.ind], pcap_strerror(rc));
    }
    pcap_close_read(&r);
    printf("in %u out %u", in, io.out);
    if (reassemble)
        printf(" completed %u timeouts %u overlaps %u errors %u evicted %u pending %d", ra.completed, ra.timeouts,
               ra.overlaps, ra.errors, ra.evicted, reasm_pending(&ra));
    putchar('\n');
    reasm_free(&ra);
    if (io.open && pcap_close_write(&io.w) != PCAP_OK)
        io.err = 1;
    if (io.err) {
        fprintf(stderr, "ipfrag: write error\n");
        return 2;
    }
    return rc < 0 ? 3 : 0;
}
