/* pktgen — produit un fichier pcap à partir d'un script de paquets. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dissect.h"
#include "opt.h"
#include "pcap.h"
#include "pktscript.h"
#include "util.h"

typedef struct {
    pcap_writer_t w;
    int have_writer;
    int hex;
    int raw;
    unsigned n;
    int werr;
} gen_t;

static int emit(void *ctx, uint64_t ts, const uint8_t *frame, size_t len, size_t caplen)
{
    gen_t *g = ctx;
    g->n++;
    if (g->hex) {
        char t[32];
        format_time(ts, t, sizeof t);
        printf("# frame %u t=%s len %zu", g->n, t, len);
        if (caplen < len)
            printf(" caplen %zu", caplen);
        putchar('\n');
        hexdump(stdout, frame, caplen, "");
    }
    if (g->have_writer && g->raw) {
        size_t hl = len >= 18 && frame[12] == 0x81 && frame[13] == 0x00 ? 18 : 14;
        if (len < hl || frame[hl - 2] != 0x08 || frame[hl - 1] != 0x00)
            return 0; /* trame non IPv4 : ignorée */
        frame += hl;
        len -= hl;
        caplen = caplen > hl ? caplen - hl : 0;
    }
    if (g->have_writer) {
        pcap_writer_t *w = &g->w;
        uint32_t saved = w->snaplen;
        if (caplen < w->snaplen)
            w->snaplen = (uint32_t)caplen;
        if (pcap_write(w, (uint32_t)(ts / 1000000ULL), (uint32_t)(ts % 1000000ULL), frame, len) != PCAP_OK)
            g->werr = 1;
        w->snaplen = saved;
        if (g->werr)
            return -1;
    }
    return 0;
}

static void usage(void)
{
    fputs("usage: pktgen [-H] [-R] [-o OUT.pcap] [-s SNAPLEN] SCRIPT\n", stderr);
}

int main(int argc, char **argv)
{
    gen_t g;
    opt_t op;
    const char *outpath = NULL;
    long snaplen = 65535;
    char *text;
    size_t len;
    char err[512];
    int c, n;

    memset(&g, 0, sizeof g);
    opt_init(&op, argc, argv);
    while ((c = opt_next(&op, "HRo:s:")) != -1) {
        switch (c) {
        case 'H':
            g.hex = 1;
            break;
        case 'R':
            g.raw = 1;
            break;
        case 'o':
            outpath = op.arg;
            break;
        case 's':
            if (parse_long(op.arg, &snaplen, 14, 262144) != 0) {
                fprintf(stderr, "pktgen: bad snaplen '%s'\n", op.arg);
                return 1;
            }
            break;
        case ':':
            fprintf(stderr, "pktgen: option -%c requires an argument\n", op.opt);
            usage();
            return 1;
        default:
            fprintf(stderr, "pktgen: unknown option -%c\n", op.opt);
            usage();
            return 1;
        }
    }
    if (op.ind != argc - 1 || (!outpath && !g.hex)) {
        usage();
        return 1;
    }
    if (read_file(argv[op.ind], &text, &len) != 0) {
        fprintf(stderr, "pktgen: %s: %s\n", argv[op.ind], strerror(errno));
        return 2;
    }
    if (strlen(text) != len) {
        fprintf(stderr, "pktgen: %s: embedded NUL byte\n", argv[op.ind]);
        free(text);
        return 2;
    }
    if (outpath) {
        if (pcap_open_write(&g.w, outpath, (uint32_t)snaplen, g.raw ? PCAP_LINKTYPE_RAW : PCAP_LINKTYPE_ETHERNET) != PCAP_OK) {
            fprintf(stderr, "pktgen: %s: %s\n", outpath, strerror(errno));
            free(text);
            return 2;
        }
        g.have_writer = 1;
    }
    n = pktscript_run(text, strcmp(argv[op.ind], "-") == 0 ? "<stdin>" : argv[op.ind], emit, &g, err, sizeof err);
    free(text);
    if (g.have_writer && pcap_close_write(&g.w) != PCAP_OK)
        g.werr = 1;
    if (n < 0) {
        fflush(stdout);
        fprintf(stderr, "pktgen: %s\n", err);
        return 2;
    }
    if (g.werr) {
        fprintf(stderr, "pktgen: write error\n");
        return 2;
    }
    if (outpath && strcmp(outpath, "-") != 0)
        printf("pktgen: %d frame(s) written\n", n);
    return 0;
}
