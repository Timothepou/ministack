/* segments TCP et machine d'états */
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "minitest.h"
#include "tcp.h"

#define A_IP 0x0a000001u
#define B_IP 0x0a000002u

typedef struct {
    tcp_seg_t seg[16];
    uint8_t raw[16][256];
    int n;
    int events[16];
    int nev;
} capture_t;

static void cap_out(void *ctx, ip4_t src, ip4_t dst, const uint8_t *p, size_t len)
{
    capture_t *c = ctx;
    if (c->n >= 16 || len > 256)
        return;
    memcpy(c->raw[c->n], p, len);
    tcp_parse(c->raw[c->n], len, src, dst, &c->seg[c->n]);
    c->n++;
}

static void cap_event(void *ctx, tcp_conn_t *conn, int ev)
{
    capture_t *c = ctx;
    if (c->nev < 16)
        c->events[c->nev++] = ev;
    (void)conn;
}

/* Segment de B vers A:80 */
static void inject(tcp_t *t, uint8_t flags, uint32_t seq, uint32_t ack, const char *data, vtime_t now)
{
    uint8_t buf[256];
    tcp_seg_t s;
    size_t n;
    tcp_seg_init(&s);
    s.sport = 4000;
    s.dport = 80;
    s.seq = seq;
    s.ack = ack;
    s.flags = flags;
    s.win = 1000;
    if (flags & TH_SYN) {
        s.has_mss = 1;
        s.mss = 100;
    }
    n = tcp_build(buf, sizeof buf, B_IP, A_IP, &s, (const uint8_t *)data, data ? strlen(data) : 0);
    tcp_input(t, B_IP, A_IP, buf, n, now);
}

TEST(test_seq_compare)
{
    CHECK(seq_lt(1, 2));
    CHECK(seq_lt(0xfffffff0u, 5));
    CHECK(seq_gt(5, 0xfffffff0u));
    CHECK(seq_leq(7, 7));
    CHECK(seq_geq(0x80000000u, 1));
}

TEST(test_segment_roundtrip)
{
    uint8_t buf[128];
    tcp_seg_t s, r;
    char f[12], o[128];
    size_t n;
    tcp_seg_init(&s);
    s.sport = 1234;
    s.dport = 80;
    s.seq = 0x01020304;
    s.flags = TH_SYN;
    s.win = 512;
    s.has_mss = 1;
    s.mss = 1460;
    s.has_ws = 1;
    s.ws = 7;
    s.sack_ok = 1;
    s.has_ts = 1;
    s.tsval = 1000;
    s.tsecr = 0;
    n = tcp_build(buf, sizeof buf, A_IP, B_IP, &s, (const uint8_t *)"xy", 2);
    CHECK_EQ_U(n, 20 + 20 + 2);
    CHECK_EQ_I(tcp_parse(buf, n, A_IP, B_IP, &r), TCP_OK);
    CHECK_EQ_U(r.seq, 0x01020304);
    CHECK_EQ_U(r.mss, 1460);
    CHECK_EQ_U(r.ws, 7);
    CHECK(r.sack_ok);
    CHECK_EQ_U(r.tsval, 1000);
    CHECK_EQ_U(r.plen, 2);
    tcp_opts_describe(&r, o, sizeof o);
    CHECK_STR(o, "mss 1460,sackOK,TS val 1000 ecr 0,wscale 7");
    tcp_flags_str(TH_SYN | TH_ACK, f);
    CHECK_STR(f, "S.");
    tcp_flags_str(0, f);
    CHECK_STR(f, "-");
    CHECK_EQ_I(tcp_parse(buf, n, A_IP, A_IP, &r), TCP_ECKSUM);
    buf[12] = 0x20;
    CHECK_EQ_I(tcp_parse(buf, n, A_IP, B_IP, &r), TCP_EOFF);
}

TEST(test_reset_closed_port)
{
    static capture_t c;
    tcp_t t;
    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    inject(&t, TH_SYN, 500, 0, NULL, 0);
    CHECK_EQ_I(c.n, 1);
    CHECK_EQ_U(c.seg[0].flags, TH_RST | TH_ACK);
    CHECK_EQ_U(c.seg[0].ack, 501);
    inject(&t, TH_ACK, 501, 777, NULL, 0);
    CHECK_EQ_U(c.seg[1].flags, TH_RST);
    CHECK_EQ_U(c.seg[1].seq, 777);
    inject(&t, TH_RST, 1, 0, NULL, 0);
    CHECK_EQ_I(c.n, 2);
    tcp_free(&t);
}

static tcp_conn_t *handshake(tcp_t *t, capture_t *c)
{
    tcp_listen(t, 80);
    inject(t, TH_SYN, 100, 0, NULL, 0);
    inject(t, TH_ACK, 101, t->iss_base + 1, NULL, 1000);
    (void)c;
    return tcp_find(t, A_IP, 80, B_IP, 4000);
}

TEST(test_passive_open_and_close)
{
    static capture_t c;
    tcp_t t;
    tcp_conn_t *conn;
    uint8_t buf[32];

    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    t.iss_base = 5000;
    conn = handshake(&t, &c);
    CHECK(conn != NULL);
    CHECK_EQ_U(c.seg[0].flags, TH_SYN | TH_ACK);
    CHECK_EQ_U(c.seg[0].seq, 5000);
    CHECK_EQ_U(c.seg[0].ack, 101);
    CHECK_EQ_I(conn->state, TCPS_ESTABLISHED);
    CHECK_EQ_U(conn->peer_mss, 100);
    CHECK_EQ_I(c.events[0], TCP_EV_ESTABLISHED);
    inject(&t, TH_ACK | TH_PSH, 101, 5001, "hello", 2000);
    CHECK_EQ_I(c.events[1], TCP_EV_DATA);
    CHECK_EQ_U(c.seg[1].ack, 106);
    CHECK_EQ_U(tcp_read(&t, conn, buf, sizeof buf), 5);
    CHECK_MEM(buf, "hello", 5);
    /* envoi de 250 octets : MSS 100 => 3 segments */
    {
        uint8_t big[250];
        memset(big, 'z', sizeof big);
        CHECK_EQ_I(tcp_send(&t, conn, big, sizeof big, 3000), 250);
    }
    CHECK_EQ_I(c.n, 5);
    CHECK_EQ_U(c.seg[4].plen, 50);
    CHECK_EQ_U(c.seg[4].flags, TH_ACK | TH_PSH);
    CHECK_EQ_U(conn->rto_deadline, 3000 + VT_SEC(1));
    inject(&t, TH_ACK, 106, 5251, NULL, 4000);
    CHECK_EQ_U(conn->rto_deadline, VT_NEVER);
    CHECK_EQ_U(conn->sndq.len, 0);
    inject(&t, TH_ACK | TH_FIN, 106, 5251, NULL, 5000);
    CHECK_EQ_I(conn->state, TCPS_CLOSE_WAIT);
    CHECK_EQ_I(tcp_close(&t, conn, 6000), 0);
    CHECK_EQ_I(conn->state, TCPS_LAST_ACK);
    CHECK_EQ_U(c.seg[c.n - 1].flags, TH_ACK | TH_FIN);
    inject(&t, TH_ACK, 107, 5252, NULL, 7000);
    CHECK_EQ_I(tcp_conn_count(&t), 0);
    CHECK_EQ_I(c.events[c.nev - 1], TCP_EV_CLOSED);
    tcp_free(&t);
}

TEST(test_out_of_order_dup_ack)
{
    static capture_t c;
    tcp_t t;
    tcp_conn_t *conn;
    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    conn = handshake(&t, &c);
    inject(&t, TH_ACK, 111, t.iss_base + 1, "later", 2000);
    CHECK_EQ_U(c.seg[c.n - 1].ack, 101);
    CHECK_EQ_U(conn->rcvlen, 0);
    /* données déjà reçues en partie : seule la fin est gardée */
    inject(&t, TH_ACK, 101, t.iss_base + 1, "abc", 2100);
    inject(&t, TH_ACK, 102, t.iss_base + 1, "bcdef", 2200);
    CHECK_EQ_U(conn->rcvlen, 6);
    CHECK_MEM(conn->rcvbuf, "abcdef", 6);
    tcp_free(&t);
}

TEST(test_active_open_retransmit)
{
    static capture_t c;
    tcp_t t;
    tcp_conn_t *conn;
    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    t.max_retries = 2;
    conn = tcp_connect(&t, A_IP, 4000, B_IP, 80, 0);
    CHECK(conn != NULL);
    CHECK_EQ_U(c.seg[0].flags, TH_SYN);
    CHECK_EQ_U(tcp_next_deadline(&t), VT_SEC(1));
    tcp_timer(&t, VT_SEC(1));
    CHECK_EQ_I(c.n, 2);
    CHECK_EQ_U(tcp_next_deadline(&t), VT_SEC(3));
    tcp_timer(&t, VT_SEC(3));
    tcp_timer(&t, VT_SEC(7));
    CHECK_EQ_I(c.n, 3);
    CHECK_EQ_I(tcp_conn_count(&t), 0);
    CHECK_EQ_I(c.events[0], TCP_EV_TIMEOUT);
    tcp_free(&t);
}

TEST(test_active_open_refused)
{
    static capture_t c;
    tcp_t t;
    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    tcp_connect(&t, A_IP, 80, B_IP, 4000, 0);
    {
        uint8_t buf[64];
        tcp_seg_t s;
        size_t n;
        tcp_seg_init(&s);
        s.sport = 4000;
        s.dport = 80;
        s.ack = t.iss_base + 1;
        s.flags = TH_RST | TH_ACK;
        n = tcp_build(buf, sizeof buf, B_IP, A_IP, &s, NULL, 0);
        tcp_input(&t, B_IP, A_IP, buf, n, 10);
    }
    CHECK_EQ_I(tcp_conn_count(&t), 0);
    CHECK_EQ_I(c.events[0], TCP_EV_RESET);
    tcp_free(&t);
}

TEST(test_window_advertisement)
{
    static capture_t c;
    tcp_t t;
    memset(&c, 0, sizeof c);
    tcp_init(&t, cap_out, cap_event, &c);
    t.rcvbuf = 70000;
    tcp_listen(&t, 80);
    inject(&t, TH_SYN, 1, 0, NULL, 0);
    /* sans mise à l'échelle, la fenêtre annoncée est tronquée sur 16 bits */
    CHECK_EQ_U(c.seg[0].win, (uint16_t)70000);
    tcp_free(&t);
}

void suite_tcp(void)
{
    log_init(NULL, LOG_ERROR);
    RUN(test_seq_compare);
    RUN(test_segment_roundtrip);
    RUN(test_reset_closed_port);
    RUN(test_passive_open_and_close);
    RUN(test_out_of_order_dup_ack);
    RUN(test_active_open_retransmit);
    RUN(test_active_open_refused);
    RUN(test_window_advertisement);
}
