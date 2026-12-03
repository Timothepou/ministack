/* stacksim — fait tourner un hôte IPv4 simulé sur un fichier pcap d'entrée. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "log.h"
#include "opt.h"
#include "pcap.h"
#include "stack.h"
#include "util.h"

typedef struct {
    pcap_writer_t w;
    int open;
    int err;
    unsigned frames;
} sim_out_t;

static void on_output(void *ctx, vtime_t ts, const uint8_t *frame, size_t len)
{
    sim_out_t *o = ctx;
    o->frames++;
    if (o->open && pcap_write(&o->w, (uint32_t)(ts / 1000000ULL), (uint32_t)(ts % 1000000ULL), frame, len) != PCAP_OK)
        o->err = 1;
}

static void usage(void)
{
    fputs("usage: stacksim -c CONFIG [-w OUT.pcap] [-t END] [-l LEVEL] [-s] [-q] [INPUT.pcap]\n", stderr);
}

int main(int argc, char **argv)
{
    static host_t host;
    static config_t cfg;
    sim_out_t out;
    opt_t op;
    const char *cfgpath = NULL, *outpath = NULL, *input = NULL;
    uint64_t end = 0;
    int have_end = 0, stats = 0, quiet = 0, level = -1, c, rc, status = 0;
    char err[512];

    memset(&out, 0, sizeof out);
    opt_init(&op, argc, argv);
    while ((c = opt_next(&op, "c:w:t:l:sq")) != -1) {
        switch (c) {
        case 'c':
            cfgpath = op.arg;
            break;
        case 'w':
            outpath = op.arg;
            break;
        case 't':
            if (parse_time(op.arg, &end) != 0) {
                fprintf(stderr, "stacksim: bad time '%s'\n", op.arg);
                return 1;
            }
            have_end = 1;
            break;
        case 'l':
            level = log_level_parse(op.arg);
            if (level < 0) {
                fprintf(stderr, "stacksim: bad log level '%s'\n", op.arg);
                return 1;
            }
            break;
        case 's':
            stats = 1;
            break;
        case 'q':
            quiet = 1;
            break;
        case ':':
            fprintf(stderr, "stacksim: option -%c requires an argument\n", op.opt);
            usage();
            return 1;
        default:
            fprintf(stderr, "stacksim: unknown option -%c\n", op.opt);
            usage();
            return 1;
        }
    }
    if (!cfgpath || op.ind < argc - 1) {
        usage();
        return 1;
    }
    if (op.ind == argc - 1)
        input = argv[op.ind];

    host_init(&host, on_output, &out);
    log_init(quiet ? NULL : stdout, LOG_INFO);
    config_init(&cfg);
    if (config_load(&cfg, cfgpath, err, sizeof err) != 0 || host_configure(&host, &cfg, err, sizeof err) != 0) {
        fprintf(stderr, "stacksim: %s: %s\n", cfgpath, err);
        host_free(&host);
        return 2;
    }
    if (level >= 0)
        log_set_level(level);
    if (outpath) {
        if (pcap_open_write(&out.w, outpath, 65535, PCAP_LINKTYPE_ETHERNET) != PCAP_OK) {
            fprintf(stderr, "stacksim: cannot write '%s'\n", outpath);
            host_free(&host);
            return 2;
        }
        out.open = 1;
    }

    if (input) {
        pcap_reader_t r;
        pcap_pkt_t pkt;
        rc = pcap_open_read(&r, input);
        if (rc != PCAP_OK) {
            fprintf(stderr, "stacksim: %s: %s\n", input, pcap_strerror(rc));
            status = 3;
        } else if (r.linktype != PCAP_LINKTYPE_ETHERNET) {
            fprintf(stderr, "stacksim: %s: unsupported link type %u\n", input, r.linktype);
            pcap_close_read(&r);
            status = 3;
        } else {
            while ((rc = pcap_next(&r, &pkt)) == 1) {
                vtime_t ts = (vtime_t)pkt.ts_sec * 1000000ULL + pkt.ts_usec;
                if (pkt.caplen < pkt.origlen) {
                    host_advance(&host, ts);
                    log_msg(LOG_INFO, "drop", "frame %u truncated by capture", r.count);
                    continue;
                }
                host_input(&host, pkt.data, pkt.caplen, ts);
            }
            if (rc < 0) {
                fflush(stdout);
                fprintf(stderr, "stacksim: %s: %s\n", input, pcap_strerror(rc));
                status = 3;
            }
            pcap_close_read(&r);
        }
    }
    if (status == 0 && have_end)
        host_advance(&host, end);
    if (stats && status == 0) {
        if (!quiet)
            printf("--\n");
        host_dump(&host, stdout);
    }
    if (out.open && pcap_close_write(&out.w) != PCAP_OK)
        out.err = 1;
    if (out.err) {
        fprintf(stderr, "stacksim: write error\n");
        status = 2;
    }
    host_free(&host);
    return status;
}
