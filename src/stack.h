#ifndef STACK_H
#define STACK_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "addr.h"
#include "clock.h"
#include "config.h"
#include "frag.h"
#include "route.h"
#include "tcp.h"

#define HOST_MAX_PENDING 16
#define HOST_MAX_ARPREQ 8
#define HOST_MAX_PORTS 8
#define HOST_MAX_DNS 16
#define HOST_MAX_PING 64

typedef void (*host_out_fn)(void *ctx, vtime_t ts, const uint8_t *frame, size_t len);

typedef struct {
    ip4_t nexthop;
    uint8_t *pkt;
    size_t len;
} pending_t;

typedef struct {
    int active;
    ip4_t ip;
    int tries;
    vtime_t next_try;
} arpreq_t;

typedef struct {
    char name[64];
    ip4_t addr;
} dns_record_t;

typedef struct {
    unsigned rx_frames, rx_bytes, tx_frames, tx_bytes;
    unsigned rx_dropped, not_for_us, bad_cksum;
    unsigned arp_rx, arp_tx;
    unsigned ip_rx, ip_fwd, ip_frag_out, ip_reasm, no_route, ttl_exceeded;
    unsigned icmp_rx, icmp_tx, udp_rx, udp_tx, tcp_rx, dns_queries;
} host_stats_t;

typedef struct {
    char name[32];
    mac_t mac;
    ip4_t ip;
    int plen;
    int mtu;
    uint8_t ttl;
    int forwarding;
    int icmp_echo;
    int icmp_errors;

    rtable_t rt;
    reasm_t reasm;
    tcp_t tcp;

    uint16_t udp_echo[HOST_MAX_PORTS];
    int nudp_echo;
    uint16_t udp_discard[HOST_MAX_PORTS];
    int nudp_discard;
    dns_record_t dns[HOST_MAX_DNS];
    int ndns;
    uint32_t dns_ttl;

    pending_t pending[HOST_MAX_PENDING];
    int npending;
    arpreq_t arpreq[HOST_MAX_ARPREQ];
    vtime_t arp_retry;
    int arp_tries;

    struct {
        int enabled;
        ip4_t target;
        int count;
        int sent;
        int received;
        vtime_t interval;
        vtime_t next;
        uint16_t id;
        int size;
        vtime_t sent_at[HOST_MAX_PING];
    } ping;

    struct {
        int enabled;
        int started;
        ip4_t rip;
        uint16_t rport;
        uint16_t lport;
        vtime_t start;
        uint8_t data[CFG_VALUE_LEN];
        size_t dlen;
        tcp_conn_t *conn;
        size_t received;
    } client;

    host_out_fn out;
    void *out_ctx;
    vtime_t now;
    host_stats_t st;
} host_t;

void host_init(host_t *h, host_out_fn out, void *ctx);
void host_free(host_t *h);
/* Applique une configuration ; 0 si succès, sinon err décrit le problème. */
int host_configure(host_t *h, config_t *cfg, char *err, size_t errcap);
/* Traite une trame reçue à l'instant now (les temporisations échues passent d'abord). */
void host_input(host_t *h, const uint8_t *frame, size_t len, vtime_t now);
/* Fait avancer l'horloge jusqu'à until en déclenchant les temporisations. */
void host_advance(host_t *h, vtime_t until);
vtime_t host_next_deadline(const host_t *h);
void host_dump(host_t *h, FILE *f);

#endif
