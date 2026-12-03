#ifndef ROUTE_H
#define ROUTE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "addr.h"

#define ROUTE_MAX 64
#define ROUTE_IFNAMSIZ 16

typedef struct {
    ip4_t net;
    int len;
    ip4_t gw; /* 0 : réseau directement connecté */
    char ifname[ROUTE_IFNAMSIZ];
    int metric;
} route_t;

typedef struct {
    route_t r[ROUTE_MAX];
    int n;
    int sorted;
} rtable_t;

enum { RT_OK = 0, RT_EFULL = -1, RT_EEXIST = -2, RT_ENOENT = -3, RT_ESYNTAX = -4, RT_EHOST = -5 };

void rt_init(rtable_t *t);
/* net est masqué par len. Une route identique (net, len, gw) existante est refusée. */
int rt_add(rtable_t *t, ip4_t net, int len, ip4_t gw, const char *ifname, int metric);
int rt_del(rtable_t *t, ip4_t net, int len);
/* Plus long préfixe, puis plus petite métrique. NULL si aucune route. */
const route_t *rt_lookup(rtable_t *t, ip4_t dst);
/* Prochain saut pour dst : la passerelle, ou dst lui-même si réseau connecté. */
int rt_nexthop(rtable_t *t, ip4_t dst, ip4_t *nexthop, const route_t **route);
/* "NET/LEN|default [via GW] [dev IF] [metric N]" ; err reçoit un message. */
int rt_parse_line(rtable_t *t, const char *line, char *err, size_t errcap);
/* Charge un fichier de routes ; renvoie le nombre de routes ou < 0 (err rempli avec la ligne). */
int rt_load(rtable_t *t, FILE *f, char *err, size_t errcap);
void rt_sort(rtable_t *t);
void rt_format(const route_t *r, char *out, size_t cap);
void rt_dump(rtable_t *t, FILE *f);
/* Agrège les routes sœurs (même passerelle, interface et métrique) ; renvoie le nombre de fusions. */
int rt_aggregate(rtable_t *t);
const char *rt_strerror(int err);

#endif
