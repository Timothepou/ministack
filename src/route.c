#include "route.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void rt_init(rtable_t *t)
{
    memset(t, 0, sizeof *t);
    t->sorted = 1;
}

int rt_add(rtable_t *t, ip4_t net, int len, ip4_t gw, const char *ifname, int metric)
{
    route_t *r;
    int i;

    net &= ip4_netmask(len);
    for (i = 0; i < t->n; i++)
        if (t->r[i].net == net && t->r[i].len == len && t->r[i].gw == gw)
            return RT_EEXIST;
    if (t->n >= ROUTE_MAX)
        return RT_EFULL;
    r = &t->r[t->n++];
    r->net = net;
    r->len = len;
    r->gw = gw;
    strncpy(r->ifname, ifname ? ifname : "eth0", sizeof r->ifname);
    r->metric = metric;
    t->sorted = 0;
    return RT_OK;
}

int rt_del(rtable_t *t, ip4_t net, int len)
{
    int i;
    net &= ip4_netmask(len);
    for (i = 0; i < t->n; i++) {
        if (t->r[i].net == net && t->r[i].len == len) {
            memmove(&t->r[i], &t->r[i + 1], (size_t)(t->n - i - 1) * sizeof(route_t));
            t->n--;
            return RT_OK;
        }
    }
    return RT_ENOENT;
}

static int route_cmp(const void *pa, const void *pb)
{
    const route_t *a = pa;
    const route_t *b = pb;
    if (a->len != b->len)
        return b->len - a->len;
    if (a->metric != b->metric)
        return a->metric - b->metric;
    return (a->net > b->net) - (a->net < b->net);
}

void rt_sort(rtable_t *t)
{
    if (!t->sorted) {
        qsort(t->r, (size_t)t->n, sizeof(route_t), route_cmp);
        t->sorted = 1;
    }
}

const route_t *rt_lookup(rtable_t *t, ip4_t dst)
{
    int i;
    rt_sort(t);
    for (i = 0; i < t->n; i++)
        if (ip4_in_prefix(dst, t->r[i].net, t->r[i].len))
            return &t->r[i];
    return NULL;
}

int rt_nexthop(rtable_t *t, ip4_t dst, ip4_t *nexthop, const route_t **route)
{
    const route_t *r = rt_lookup(t, dst);
    if (!r)
        return RT_ENOENT;
    *nexthop = r->gw ? r->gw : dst;
    if (route)
        *route = r;
    return RT_OK;
}

static char *next_word(char **p)
{
    char *s = *p, *w;
    while (*s && isspace((unsigned char)*s))
        s++;
    if (!*s) {
        *p = s;
        return NULL;
    }
    w = s;
    while (*s && !isspace((unsigned char)*s))
        s++;
    if (*s)
        *s++ = '\0';
    *p = s;
    return w;
}

int rt_parse_line(rtable_t *t, const char *line, char *err, size_t errcap)
{
    char buf[256];
    char *p = buf, *w;
    ip4_t net = 0, gw = 0;
    int len = 0, metric = 0, rc;
    const char *ifname = "eth0";

    if (strlen(line) >= sizeof buf) {
        snprintf(err, errcap, "line too long");
        return RT_ESYNTAX;
    }
    strcpy(buf, line);
    w = next_word(&p);
    if (!w) {
        snprintf(err, errcap, "empty route");
        return RT_ESYNTAX;
    }
    if (strcmp(w, "default") == 0) {
        net = 0;
        len = 0;
    } else if (cidr_parse(w, &net, &len) != 0) {
        snprintf(err, errcap, "bad prefix '%s'", w);
        return RT_ESYNTAX;
    } else if ((net & ~ip4_netmask(len)) != 0) {
        snprintf(err, errcap, "host bits set in '%s'", w);
        return RT_EHOST;
    }
    while ((w = next_word(&p)) != NULL) {
        char *arg = next_word(&p);
        if (!arg) {
            snprintf(err, errcap, "missing value after '%s'", w);
            return RT_ESYNTAX;
        }
        if (strcmp(w, "via") == 0) {
            if (ip4_aton(arg, &gw) != 0) {
                snprintf(err, errcap, "bad gateway '%s'", arg);
                return RT_ESYNTAX;
            }
        } else if (strcmp(w, "dev") == 0) {
            ifname = arg;
        } else if (strcmp(w, "metric") == 0) {
            if (!isdigit((unsigned char)arg[0])) {
                snprintf(err, errcap, "bad metric '%s'", arg);
                return RT_ESYNTAX;
            }
            metric = atoi(arg);
        } else {
            snprintf(err, errcap, "unknown keyword '%s'", w);
            return RT_ESYNTAX;
        }
    }
    rc = rt_add(t, net, len, gw, ifname, metric);
    if (rc != RT_OK)
        snprintf(err, errcap, "%s", rt_strerror(rc));
    return rc;
}

int rt_load(rtable_t *t, FILE *f, char *err, size_t errcap)
{
    char line[512];
    int lineno = 0, count = 0;

    while (fgets(line, sizeof line, f)) {
        char msg[200];
        char *s, *hash;
        int rc;
        lineno++;
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        s = str_trim(line);
        if (!*s)
            continue;
        rc = rt_parse_line(t, s, msg, sizeof msg);
        if (rc != RT_OK) {
            snprintf(err, errcap, "line %d: %s", lineno, msg);
            return rc;
        }
        count++;
    }
    return count;
}

void rt_format(const route_t *r, char *out, size_t cap)
{
    char net[IP4_STRLEN], gw[IP4_STRLEN];
    ip4_format(r->net, net);
    ip4_format(r->gw, gw);
    if (r->len == 0 && r->net == 0)
        snprintf(out, cap, "default");
    else
        snprintf(out, cap, "%s/%d", net, r->len);
    if (r->gw) {
        size_t n = strlen(out);
        snprintf(out + n, cap - n, " via %s", gw);
    }
    {
        size_t n = strlen(out);
        snprintf(out + n, cap - n, " dev %s metric %d", r->ifname, r->metric);
    }
}

void rt_dump(rtable_t *t, FILE *f)
{
    int i;
    rt_sort(t);
    for (i = 0; i < t->n; i++) {
        char line[128];
        rt_format(&t->r[i], line, sizeof line);
        fprintf(f, "%s\n", line);
    }
}

int rt_aggregate(rtable_t *t)
{
    int merged = 0, changed = 1;

    while (changed) {
        int i, j;
        changed = 0;
        for (i = 0; i < t->n && !changed; i++) {
            route_t *a = &t->r[i];
            if (a->len == 0)
                continue;
            for (j = 0; j < t->n; j++) {
                route_t *b = &t->r[j];
                ip4_t bit;
                if (i == j || b->len != a->len || b->gw != a->gw || b->metric != a->metric ||
                    strncmp(a->ifname, b->ifname, ROUTE_IFNAMSIZ) != 0)
                    continue;
                bit = 1u << (32 - a->len);
                if ((a->net ^ b->net) != bit)
                    continue;
                /* a et b sont sœurs : on garde le parent dans a, on retire b. */
                a->len--;
                a->net &= ip4_netmask(a->len);
                *b = t->r[t->n - 1];
                t->n--;
                t->sorted = 0;
                merged++;
                changed = 1;
                break;
            }
        }
    }
    return merged;
}

const char *rt_strerror(int err)
{
    switch (err) {
    case RT_OK:
        return "ok";
    case RT_EFULL:
        return "routing table full";
    case RT_EEXIST:
        return "route already exists";
    case RT_ENOENT:
        return "no such route";
    case RT_ESYNTAX:
        return "syntax error";
    case RT_EHOST:
        return "host bits set";
    default:
        return "unknown error";
    }
}
