/* routecalc — consulte une table de routage IPv4 (plus long préfixe). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addr.h"
#include "opt.h"
#include "route.h"
#include "util.h"

static void usage(void)
{
    fputs("usage: routecalc -r ROUTES [-d] [-a] [ADDRESS...]\n", stderr);
}

static int query(rtable_t *t, const char *s)
{
    ip4_t a, nh;
    const route_t *r;
    char addr[IP4_STRLEN], net[IP4_STRLEN];

    if (ip4_aton(s, &a) != 0) {
        fprintf(stderr, "routecalc: bad address '%s'\n", s);
        return -1;
    }
    ip4_format(a, addr);
    if (rt_nexthop(t, a, &nh, &r) != RT_OK) {
        printf("%s unreachable\n", addr);
        return 1;
    }
    ip4_format(r->net, net);
    if (r->gw)
        printf("%s via %s dev %s (route %s/%d metric %d)\n", addr, ip4_ntoa(nh), r->ifname, net, r->len, r->metric);
    else
        printf("%s dev %s (route %s/%d metric %d)\n", addr, r->ifname, net, r->len, r->metric);
    return 0;
}

int main(int argc, char **argv)
{
    static rtable_t t;
    opt_t op;
    const char *path = NULL;
    int dump = 0, agg = 0, c, i, n, failures = 0;
    char err[256];
    FILE *f;

    opt_init(&op, argc, argv);
    while ((c = opt_next(&op, "r:da")) != -1) {
        switch (c) {
        case 'r':
            path = op.arg;
            break;
        case 'd':
            dump = 1;
            break;
        case 'a':
            agg = 1;
            break;
        case ':':
            fprintf(stderr, "routecalc: option -%c requires an argument\n", op.opt);
            usage();
            return 1;
        default:
            fprintf(stderr, "routecalc: unknown option -%c\n", op.opt);
            usage();
            return 1;
        }
    }
    if (!path) {
        usage();
        return 1;
    }
    f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "routecalc: cannot open '%s'\n", path);
        return 2;
    }
    rt_init(&t);
    n = rt_load(&t, f, err, sizeof err);
    fclose(f);
    if (n < 0) {
        fprintf(stderr, "routecalc: %s: %s\n", path, err);
        return 2;
    }
    if (agg)
        printf("aggregated %d route(s)\n", rt_aggregate(&t));
    if (dump)
        rt_dump(&t, stdout);
    if (op.ind < argc) {
        for (i = op.ind; i < argc; i++)
            if (query(&t, argv[i]) != 0)
                failures++;
    } else if (!dump && !agg) {
        char line[256];
        while (fgets(line, sizeof line, stdin)) {
            char *s = str_trim(line);
            if (!*s || *s == '#')
                continue;
            if (query(&t, s) != 0)
                failures++;
        }
    }
    return failures ? 3 : 0;
}
