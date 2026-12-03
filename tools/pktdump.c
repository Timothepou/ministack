/* pktdump — affiche le contenu d'un fichier pcap, une ligne par trame. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dissect.h"
#include "opt.h"
#include "pcap.h"
#include "util.h"

static void usage(void)
{
    fputs("usage: pktdump [-v] [-x] [-s] [-q] [-c COUNT] [-p PROTO[,PROTO...]] FILE\n", stderr);
}

static int parse_filter(const char *arg, unsigned *mask)
{
    char buf[128];
    char *p, *tok;
    if (strlen(arg) >= sizeof buf)
        return -1;
    strcpy(buf, arg);
    *mask = 0;
    for (p = buf; (tok = strtok(p, ",")) != NULL; p = NULL) {
        unsigned m = dissect_proto_parse(tok);
        if (!m) {
            fprintf(stderr, "pktdump: unknown protocol '%s'\n", tok);
            return -1;
        }
        *mask |= m;
    }
    return *mask ? 0 : -1;
}

int main(int argc, char **argv)
{
    dissect_opts_t o = {0, 0, 0};
    dissect_stats_t st;
    pcap_reader_t r;
    pcap_pkt_t pkt;
    opt_t op;
    int c, rc, quiet = 0, stats = 0;
    unsigned filter = 0;
    long limit = -1, shown = 0;
    uint32_t idx = 0;
    FILE *sink = stdout;

    memset(&st, 0, sizeof st);
    opt_init(&op, argc, argv);
    while ((c = opt_next(&op, "vxsqc:p:")) != -1) {
        switch (c) {
        case 'v':
            o.verbose = 1;
            break;
        case 'x':
            o.hex = 1;
            break;
        case 's':
            stats = 1;
            break;
        case 'q':
            quiet = 1;
            break;
        case 'c':
            if (parse_long(op.arg, &limit, 0, 1000000000L) != 0) {
                fprintf(stderr, "pktdump: bad count '%s'\n", op.arg);
                return 1;
            }
            break;
        case 'p':
            if (parse_filter(op.arg, &filter) != 0)
                return 1;
            break;
        case ':':
            fprintf(stderr, "pktdump: option -%c requires an argument\n", op.opt);
            usage();
            return 1;
        default:
            fprintf(stderr, "pktdump: unknown option -%c\n", op.opt);
            usage();
            return 1;
        }
    }
    if (op.ind != argc - 1) {
        usage();
        return 1;
    }
    if (quiet) {
        sink = fopen("/dev/null", "w");
        if (!sink) {
            perror("pktdump: /dev/null");
            return 2;
        }
    }
    rc = pcap_open_read(&r, argv[op.ind]);
    if (rc != PCAP_OK) {
        fprintf(stderr, "pktdump: %s: %s\n", argv[op.ind], pcap_strerror(rc));
        return 2;
    }
    if (r.linktype == PCAP_LINKTYPE_RAW) {
        o.raw_ip = 1;
    } else if (r.linktype != PCAP_LINKTYPE_ETHERNET) {
        fprintf(stderr, "pktdump: %s: unsupported link type %u\n", argv[op.ind], r.linktype);
        pcap_close_read(&r);
        return 2;
    }
    if (o.verbose)
        printf("# pcap %u.%u link %s snaplen %u%s%s\n", r.ver_major, r.ver_minor, pcap_linktype_name(r.linktype),
               r.snaplen, r.swapped ? " swapped" : "", r.nsec ? " nsec" : "");
    while ((rc = pcap_next(&r, &pkt)) == 1) {
        uint64_t ts = (uint64_t)pkt.ts_sec * 1000000ULL + pkt.ts_usec;
        idx++;
        if (filter && !(dissect_classify(pkt.data, pkt.caplen, o.raw_ip) & filter))
            continue;
        if (limit >= 0 && shown >= limit)
            break;
        shown++;
        dissect_frame(sink, &o, &st, idx, ts, pkt.data, pkt.caplen, pkt.origlen);
    }
    pcap_close_read(&r);
    if (sink != stdout)
        fclose(sink);
    if (stats)
        dissect_stats_print(stdout, &st);
    if (rc < 0) {
        fflush(stdout);
        fprintf(stderr, "pktdump: %s: %s after %u packet(s)\n", argv[op.ind], pcap_strerror(rc), idx);
        return 3;
    }
    return 0;
}
