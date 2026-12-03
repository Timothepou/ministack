#ifndef TCP_H
#define TCP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "addr.h"
#include "buf.h"
#include "clock.h"

#define TCP_HLEN 20
#define TCP_MAX_HLEN 60

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20
#define TH_ECE 0x40
#define TH_CWR 0x80

#define TCP_DEFAULT_MSS 536
#define TCP_MAX_LISTEN 16

/* ---- segments ---- */

typedef struct {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t doff; /* en mots de 32 bits */
    uint8_t flags;
    uint16_t win;
    uint16_t cksum;
    uint16_t urg;
    int has_mss;
    uint16_t mss;
    int has_ws;
    uint8_t ws;
    int sack_ok;
    int has_ts;
    uint32_t tsval;
    uint32_t tsecr;
    int nsack;
    uint32_t sack[4][2];
    int bad_opts;
    const uint8_t *payload;
    size_t plen;
    int cksum_ok;
} tcp_seg_t;

enum { TCP_OK = 0, TCP_ESHORT = -1, TCP_EOFF = -2, TCP_ECKSUM = -3 };

void tcp_seg_init(tcp_seg_t *s);
int tcp_parse(const uint8_t *p, size_t len, ip4_t src, ip4_t dst, tcp_seg_t *s);
/* Construit un segment avec les options présentes dans s (mss, ws, sack_ok, ts). */
size_t tcp_build(uint8_t *out, size_t cap, ip4_t src, ip4_t dst, const tcp_seg_t *s, const uint8_t *data,
                 size_t dlen);
void tcp_flags_str(uint8_t flags, char out[12]);
void tcp_opts_describe(const tcp_seg_t *s, char *out, size_t cap);
const char *tcp_strerror(int err);

/* Comparaisons modulo 2^32 (RFC 793). */
int seq_lt(uint32_t a, uint32_t b);
int seq_leq(uint32_t a, uint32_t b);
int seq_gt(uint32_t a, uint32_t b);
int seq_geq(uint32_t a, uint32_t b);

/* ---- connexions ---- */

typedef enum {
    TCPS_CLOSED,
    TCPS_LISTEN,
    TCPS_SYN_SENT,
    TCPS_SYN_RCVD,
    TCPS_ESTABLISHED,
    TCPS_FIN_WAIT_1,
    TCPS_FIN_WAIT_2,
    TCPS_CLOSE_WAIT,
    TCPS_CLOSING,
    TCPS_LAST_ACK,
    TCPS_TIME_WAIT
} tcp_state_t;

enum {
    TCP_EV_ESTABLISHED = 1,
    TCP_EV_DATA,
    TCP_EV_PEER_FIN,
    TCP_EV_CLOSED,
    TCP_EV_RESET,
    TCP_EV_TIMEOUT,
    TCP_EV_ACKED
};

typedef struct tcp_conn {
    int id;
    tcp_state_t state;
    ip4_t lip, rip;
    uint16_t lport, rport;
    uint32_t iss, snd_una, snd_nxt, snd_wnd, snd_wl1, snd_wl2;
    uint32_t irs, rcv_nxt;
    uint16_t peer_mss;
    uint8_t snd_ws; /* décalage appliqué aux fenêtres reçues */
    uint8_t rcv_ws; /* décalage appliqué aux fenêtres annoncées */
    int ws_ok;
    bytes_t sndq; /* octets à partir de snd_una (hors SYN/FIN) */
    uint8_t *rcvbuf;
    size_t rcvcap;
    size_t rcvlen;
    int fin_queued;
    int fin_sent;
    int fin_acked;
    vtime_t rto;
    vtime_t rto_deadline; /* VT_NEVER si désarmé */
    int retries;
    vtime_t tw_deadline;
    unsigned segs_in, segs_out, retrans;
    unsigned long bytes_in, bytes_out;
    void *user;
    struct tcp_conn *next;
} tcp_conn_t;

typedef void (*tcp_out_fn)(void *ctx, ip4_t src, ip4_t dst, const uint8_t *seg, size_t len);
typedef void (*tcp_event_fn)(void *ctx, tcp_conn_t *c, int ev);

typedef struct {
    tcp_conn_t *conns;
    int next_id;
    uint16_t listen[TCP_MAX_LISTEN];
    int nlisten;
    uint32_t iss_base;
    uint32_t nconn_created;
    uint16_t mss;
    int wscale; /* -1 : pas de mise à l'échelle proposée */
    size_t rcvbuf;
    vtime_t rto_init;
    vtime_t rto_max;
    int max_retries;
    vtime_t msl;
    tcp_out_fn out;
    tcp_event_fn ev;
    void *ctx;
    unsigned segs_in, segs_out, retrans, rst_out, bad_cksum, dropped;
} tcp_t;

void tcp_init(tcp_t *t, tcp_out_fn out, tcp_event_fn ev, void *ctx);
void tcp_free(tcp_t *t);
int tcp_listen(tcp_t *t, uint16_t port);
int tcp_is_listening(const tcp_t *t, uint16_t port);
tcp_conn_t *tcp_connect(tcp_t *t, ip4_t lip, uint16_t lport, ip4_t rip, uint16_t rport, vtime_t now);
void tcp_input(tcp_t *t, ip4_t src, ip4_t dst, const uint8_t *seg, size_t len, vtime_t now);
/* Met des données en file ; renvoie le nombre d'octets acceptés ou -1 si l'état l'interdit. */
long tcp_send(tcp_t *t, tcp_conn_t *c, const uint8_t *data, size_t n, vtime_t now);
size_t tcp_read(tcp_t *t, tcp_conn_t *c, uint8_t *out, size_t n);
int tcp_close(tcp_t *t, tcp_conn_t *c, vtime_t now);
void tcp_abort(tcp_t *t, tcp_conn_t *c, vtime_t now);
void tcp_timer(tcp_t *t, vtime_t now);
vtime_t tcp_next_deadline(const tcp_t *t);
int tcp_conn_count(const tcp_t *t);
tcp_conn_t *tcp_find(tcp_t *t, ip4_t lip, uint16_t lport, ip4_t rip, uint16_t rport);
const char *tcp_state_name(tcp_state_t s);
void tcp_dump(const tcp_t *t, FILE *f);

#endif
