#include "tcp.h"

#include <stdlib.h>
#include <string.h>

#include "cksum.h"
#include "ipv4.h"
#include "log.h"
#include "util.h"

/* ------------------------------------------------------------------------ */
/* Numéros de séquence                                                       */
/* ------------------------------------------------------------------------ */

int seq_lt(uint32_t a, uint32_t b)
{
    return (int)(a - b) < 0;
}

int seq_leq(uint32_t a, uint32_t b)
{
    return (int)(a - b) <= 0;
}

int seq_gt(uint32_t a, uint32_t b)
{
    return (int)(a - b) > 0;
}

int seq_geq(uint32_t a, uint32_t b)
{
    return (int)(a - b) >= 0;
}

/* ------------------------------------------------------------------------ */
/* Segments                                                                  */
/* ------------------------------------------------------------------------ */

void tcp_seg_init(tcp_seg_t *s)
{
    memset(s, 0, sizeof *s);
    s->doff = 5;
}

static uint32_t opt_u32(const uint8_t *p)
{
    return (uint32_t)(p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]);
}

static void parse_options(const uint8_t *o, size_t len, tcp_seg_t *s)
{
    size_t i = 0;
    while (i < len) {
        uint8_t kind = o[i];
        uint8_t olen;
        if (kind == 0)
            break;
        if (kind == 1) {
            i++;
            continue;
        }
        if (i + 1 >= len) {
            s->bad_opts = 1;
            break;
        }
        olen = o[i + 1];
        if (olen < 2 || i + olen > len) {
            s->bad_opts = 1;
            break;
        }
        switch (kind) {
        case 2:
            if (olen == 4) {
                s->has_mss = 1;
                s->mss = get_be16(o + i + 2);
            } else {
                s->bad_opts = 1;
            }
            break;
        case 3:
            if (olen == 3) {
                s->has_ws = 1;
                s->ws = o[i + 2];
            } else {
                s->bad_opts = 1;
            }
            break;
        case 4:
            if (olen == 2)
                s->sack_ok = 1;
            else
                s->bad_opts = 1;
            break;
        case 5: {
            size_t j;
            if ((olen - 2) % 8 != 0) {
                s->bad_opts = 1;
                break;
            }
            for (j = 2; j + 8 <= olen && s->nsack < 4; j += 8) {
                s->sack[s->nsack][0] = get_be32(o + i + j);
                s->sack[s->nsack][1] = get_be32(o + i + j + 4);
                s->nsack++;
            }
            break;
        }
        case 8:
            if (olen == 10) {
                s->has_ts = 1;
                s->tsval = opt_u32(o + i + 2);
                s->tsecr = opt_u32(o + i + 6);
            } else {
                s->bad_opts = 1;
            }
            break;
        default:
            break;
        }
        i += olen;
    }
}

int tcp_parse(const uint8_t *p, size_t len, ip4_t src, ip4_t dst, tcp_seg_t *s)
{
    size_t hlen;

    tcp_seg_init(s);
    if (len < TCP_HLEN)
        return TCP_ESHORT;
    s->sport = get_be16(p);
    s->dport = get_be16(p + 2);
    s->seq = get_be32(p + 4);
    s->ack = get_be32(p + 8);
    s->doff = p[12] >> 4;
    s->flags = p[13];
    s->win = get_be16(p + 14);
    s->cksum = get_be16(p + 16);
    s->urg = get_be16(p + 18);
    hlen = (size_t)s->doff * 4;
    if (hlen < TCP_HLEN || hlen > len)
        return TCP_EOFF;
    parse_options(p + TCP_HLEN, hlen - TCP_HLEN, s);
    s->payload = p + hlen;
    s->plen = len - hlen;
    s->cksum_ok = cksum_l4(src, dst, IPP_TCP, p, len) == 0;
    return s->cksum_ok ? TCP_OK : TCP_ECKSUM;
}

size_t tcp_build(uint8_t *out, size_t cap, ip4_t src, ip4_t dst, const tcp_seg_t *s, const uint8_t *data,
                 size_t dlen)
{
    uint8_t opts[40];
    size_t olen = 0, hlen;
    int i;

    if (s->has_mss) {
        opts[olen++] = 2;
        opts[olen++] = 4;
        put_be16(opts + olen, s->mss);
        olen += 2;
    }
    if (s->sack_ok && s->has_ts) {
        opts[olen++] = 4;
        opts[olen++] = 2;
    } else if (s->has_ts || s->sack_ok) {
        opts[olen++] = 1;
        opts[olen++] = 1;
        if (s->sack_ok) {
            opts[olen++] = 4;
            opts[olen++] = 2;
        }
    }
    if (s->has_ts) {
        opts[olen++] = 8;
        opts[olen++] = 10;
        put_be32(opts + olen, s->tsval);
        put_be32(opts + olen + 4, s->tsecr);
        olen += 8;
    }
    if (s->has_ws) {
        opts[olen++] = 1;
        opts[olen++] = 3;
        opts[olen++] = 3;
        opts[olen++] = s->ws;
    }
    if (s->nsack > 0 && olen + 4 + 8 * (size_t)s->nsack <= sizeof opts) {
        opts[olen++] = 1;
        opts[olen++] = 1;
        opts[olen++] = 5;
        opts[olen++] = (uint8_t)(2 + 8 * s->nsack);
        for (i = 0; i < s->nsack; i++) {
            put_be32(opts + olen, s->sack[i][0]);
            put_be32(opts + olen + 4, s->sack[i][1]);
            olen += 8;
        }
    }
    while (olen & 3)
        opts[olen++] = 0;
    hlen = TCP_HLEN + olen;
    if (cap < hlen + dlen)
        return 0;
    put_be16(out, s->sport);
    put_be16(out + 2, s->dport);
    put_be32(out + 4, s->seq);
    put_be32(out + 8, s->ack);
    out[12] = (uint8_t)((hlen / 4) << 4);
    out[13] = s->flags;
    put_be16(out + 14, s->win);
    put_be16(out + 16, 0);
    put_be16(out + 18, s->urg);
    memcpy(out + TCP_HLEN, opts, olen);
    if (dlen)
        memmove(out + hlen, data, dlen);
    put_be16(out + 16, cksum_l4(src, dst, IPP_TCP, out, hlen + dlen));
    return hlen + dlen;
}

void tcp_flags_str(uint8_t flags, char out[12])
{
    static const struct {
        uint8_t bit;
        char c;
    } tab[] = {{TH_FIN, 'F'}, {TH_SYN, 'S'}, {TH_RST, 'R'}, {TH_PSH, 'P'},
               {TH_URG, 'U'}, {TH_ECE, 'E'}, {TH_CWR, 'W'}, {TH_ACK, '.'}};
    size_t i, n = 0;
    for (i = 0; i < ARRAY_LEN(tab); i++)
        if (flags & tab[i].bit)
            out[n++] = tab[i].c;
    if (!n)
        out[n++] = '-';
    out[n] = '\0';
}

void tcp_opts_describe(const tcp_seg_t *s, char *out, size_t cap)
{
    size_t n = 0;
    int i;

    out[0] = '\0';
#define ADD(...)                                                                                   \
    do {                                                                                           \
        if (n < cap)                                                                               \
            n += (size_t)snprintf(out + n, cap - n, __VA_ARGS__);                                  \
    } while (0)
    if (s->has_mss)
        ADD("%smss %u", n ? "," : "", s->mss);
    if (s->sack_ok)
        ADD("%ssackOK", n ? "," : "");
    if (s->has_ts)
        ADD("%sTS val %u ecr %u", n ? "," : "", s->tsval, s->tsecr);
    if (s->has_ws)
        ADD("%swscale %u", n ? "," : "", s->ws);
    for (i = 0; i < s->nsack; i++)
        ADD("%ssack %u-%u", n ? "," : "", s->sack[i][0], s->sack[i][1]);
    if (s->bad_opts)
        ADD("%sbad-opts", n ? "," : "");
#undef ADD
}

const char *tcp_strerror(int err)
{
    switch (err) {
    case TCP_OK:
        return "ok";
    case TCP_ESHORT:
        return "truncated header";
    case TCP_EOFF:
        return "bad data offset";
    case TCP_ECKSUM:
        return "bad checksum";
    default:
        return "unknown error";
    }
}

/* ------------------------------------------------------------------------ */
/* Connexions                                                                */
/* ------------------------------------------------------------------------ */

static const char *const state_names[] = {"CLOSED",     "LISTEN",     "SYN_SENT",   "SYN_RCVD",
                                          "ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT",
                                          "CLOSING",    "LAST_ACK",   "TIME_WAIT"};

const char *tcp_state_name(tcp_state_t s)
{
    if ((size_t)s < ARRAY_LEN(state_names))
        return state_names[s];
    return "?";
}

void tcp_init(tcp_t *t, tcp_out_fn out, tcp_event_fn ev, void *ctx)
{
    memset(t, 0, sizeof *t);
    t->next_id = 1;
    t->iss_base = 1000;
    t->mss = 1460;
    t->wscale = -1;
    t->rcvbuf = 8192;
    t->rto_init = VT_SEC(1);
    t->rto_max = VT_SEC(60);
    t->max_retries = 5;
    t->msl = VT_SEC(30);
    t->out = out;
    t->ev = ev;
    t->ctx = ctx;
}

static void conn_free(tcp_conn_t *c)
{
    bytes_free(&c->sndq);
    free(c->rcvbuf);
    free(c);
}

void tcp_free(tcp_t *t)
{
    tcp_conn_t *c = t->conns;
    while (c) {
        tcp_conn_t *n = c->next;
        conn_free(c);
        c = n;
    }
    t->conns = NULL;
}

int tcp_listen(tcp_t *t, uint16_t port)
{
    if (tcp_is_listening(t, port))
        return 0;
    if (t->nlisten >= TCP_MAX_LISTEN)
        return -1;
    t->listen[t->nlisten++] = port;
    return 0;
}

int tcp_is_listening(const tcp_t *t, uint16_t port)
{
    int i;
    for (i = 0; i < t->nlisten; i++)
        if (t->listen[i] == port)
            return 1;
    return 0;
}

tcp_conn_t *tcp_find(tcp_t *t, ip4_t lip, uint16_t lport, ip4_t rip, uint16_t rport)
{
    tcp_conn_t *c;
    for (c = t->conns; c; c = c->next)
        if (c->state != TCPS_CLOSED && c->lip == lip && c->lport == lport && c->rip == rip && c->rport == rport)
            return c;
    return NULL;
}

int tcp_conn_count(const tcp_t *t)
{
    const tcp_conn_t *c;
    int n = 0;
    for (c = t->conns; c; c = c->next)
        n += c->state != TCPS_CLOSED;
    return n;
}

static void conn_name(const tcp_conn_t *c, char *out, size_t cap)
{
    char l[IP4_STRLEN], r[IP4_STRLEN];
    ip4_format(c->lip, l);
    ip4_format(c->rip, r);
    snprintf(out, cap, "%s:%u-%s:%u", l, c->lport, r, c->rport);
}

static void set_state(tcp_conn_t *c, tcp_state_t s)
{
    if (c->state == s)
        return;
    log_msg(LOG_INFO, "tcp", "conn %d %s -> %s", c->id, tcp_state_name(c->state), tcp_state_name(s));
    c->state = s;
}

static void notify(tcp_t *t, tcp_conn_t *c, int ev)
{
    if (t->ev)
        t->ev(t->ctx, c, ev);
}

static tcp_conn_t *conn_new(tcp_t *t, ip4_t lip, uint16_t lport, ip4_t rip, uint16_t rport)
{
    tcp_conn_t *c = xcalloc(1, sizeof *c);
    tcp_conn_t **pp;
    char name[64];

    c->id = t->next_id++;
    c->state = TCPS_CLOSED;
    c->lip = lip;
    c->lport = lport;
    c->rip = rip;
    c->rport = rport;
    c->iss = t->iss_base + t->nconn_created * 64000u;
    t->nconn_created++;
    c->snd_una = c->iss;
    c->snd_nxt = c->iss;
    c->peer_mss = TCP_DEFAULT_MSS;
    bytes_init(&c->sndq);
    c->rcvcap = t->rcvbuf;
    c->rcvbuf = xmalloc(c->rcvcap);
    c->rto = t->rto_init;
    c->rto_deadline = VT_NEVER;
    c->tw_deadline = VT_NEVER;
    /* ajout en fin de liste pour garder l'ordre de création */
    for (pp = &t->conns; *pp; pp = &(*pp)->next)
        ;
    *pp = c;
    conn_name(c, name, sizeof name);
    log_msg(LOG_INFO, "tcp", "conn %d %s iss=%u", c->id, name, c->iss);
    return c;
}

static void reap(tcp_t *t)
{
    tcp_conn_t **pp = &t->conns;
    while (*pp) {
        tcp_conn_t *c = *pp;
        if (c->state == TCPS_CLOSED) {
            *pp = c->next;
            conn_free(c);
        } else {
            pp = &c->next;
        }
    }
}

static size_t rcv_space(const tcp_conn_t *c)
{
    return c->rcvcap - c->rcvlen;
}

static uint16_t adv_window(const tcp_conn_t *c, int syn)
{
    size_t space = rcv_space(c);
    if (c->ws_ok && !syn)
        return (uint16_t)(space >> c->rcv_ws);
    return (uint16_t)space;
}

static uint16_t eff_mss(const tcp_t *t, const tcp_conn_t *c)
{
    return c->peer_mss < t->mss ? c->peer_mss : t->mss;
}

static void emit(tcp_t *t, ip4_t src, ip4_t dst, const tcp_seg_t *s, const uint8_t *data, size_t dlen)
{
    uint8_t buf[TCP_MAX_HLEN + 65535];
    size_t n = tcp_build(buf, sizeof buf, src, dst, s, data, dlen);
    if (!n)
        return;
    t->segs_out++;
    if (t->out)
        t->out(t->ctx, src, dst, buf, n);
}

static void conn_emit(tcp_t *t, tcp_conn_t *c, uint8_t flags, uint32_t seq, const uint8_t *data, size_t dlen)
{
    tcp_seg_t s;
    int syn = (flags & TH_SYN) != 0;

    tcp_seg_init(&s);
    s.sport = c->lport;
    s.dport = c->rport;
    s.seq = seq;
    s.flags = flags;
    if (flags & TH_ACK)
        s.ack = c->rcv_nxt;
    s.win = adv_window(c, syn);
    if (syn) {
        s.has_mss = 1;
        s.mss = t->mss;
        if (t->wscale >= 0 && (c->state == TCPS_SYN_SENT || c->ws_ok)) {
            s.has_ws = 1;
            s.ws = (uint8_t)t->wscale;
        }
    }
    c->segs_out++;
    c->bytes_out += dlen;
    emit(t, c->lip, c->rip, &s, data, dlen);
}

/* RST en réponse à un segment sans connexion (RFC 793, "If the connection does not exist"). */
static void send_reset(tcp_t *t, ip4_t src, ip4_t dst, const tcp_seg_t *in)
{
    tcp_seg_t s;
    char a[IP4_STRLEN];

    if (in->flags & TH_RST)
        return;
    tcp_seg_init(&s);
    s.sport = in->dport;
    s.dport = in->sport;
    if (in->flags & TH_ACK) {
        s.seq = in->ack;
        s.flags = TH_RST;
    } else {
        s.seq = 0;
        s.ack = in->seq + (uint32_t)in->plen + ((in->flags & TH_SYN) ? 1u : 0u) + ((in->flags & TH_FIN) ? 1u : 0u);
        s.flags = TH_RST | TH_ACK;
    }
    t->rst_out++;
    ip4_format(src, a);
    log_msg(LOG_INFO, "tcp", "reset to %s:%u", a, in->sport);
    emit(t, dst, src, &s, NULL, 0);
}

static void arm_rto(tcp_conn_t *c, vtime_t now)
{
    c->rto_deadline = now + c->rto;
}

static void send_ack(tcp_t *t, tcp_conn_t *c)
{
    conn_emit(t, c, TH_ACK, c->snd_nxt, NULL, 0);
}

static size_t data_in_flight(const tcp_conn_t *c)
{
    uint32_t flight = c->snd_nxt - c->snd_una;
    if (c->state == TCPS_SYN_SENT || c->state == TCPS_SYN_RCVD)
        return 0;
    if (c->fin_sent && !c->fin_acked)
        flight--;
    return flight;
}

/* Envoie les données en attente autorisées par la fenêtre, puis le FIN si demandé. */
static int conn_output(tcp_t *t, tcp_conn_t *c, vtime_t now)
{
    int sent = 0;

    if (c->state != TCPS_ESTABLISHED && c->state != TCPS_CLOSE_WAIT)
        return 0;
    for (;;) {
        size_t flight = data_in_flight(c);
        size_t pending = c->sndq.len - flight;
        size_t wnd_left = c->snd_wnd > flight ? c->snd_wnd - flight : 0;
        size_t n = pending;
        uint8_t flags = TH_ACK;

        if (c->fin_sent)
            break;
        if (n > eff_mss(t, c))
            n = eff_mss(t, c);
        if (n > wnd_left)
            n = wnd_left;
        if (n == 0 && !(pending == 0 && c->fin_queued))
            break;
        if (n > 0 && n == pending)
            flags |= TH_PSH;
        if (n == pending && c->fin_queued) {
            flags |= TH_FIN;
            c->fin_sent = 1;
        }
        conn_emit(t, c, flags, c->snd_nxt, c->sndq.data + flight, n);
        c->snd_nxt += (uint32_t)n + ((flags & TH_FIN) ? 1u : 0u);
        sent = 1;
        if (flags & TH_FIN) {
            set_state(c, c->state == TCPS_ESTABLISHED ? TCPS_FIN_WAIT_1 : TCPS_LAST_ACK);
            break;
        }
    }
    if (sent && c->rto_deadline == VT_NEVER)
        arm_rto(c, now);
    if (c->sndq.len > data_in_flight(c) && c->snd_wnd == 0 && c->rto_deadline == VT_NEVER)
        arm_rto(c, now); /* sonde de fenêtre nulle */
    return sent;
}

tcp_conn_t *tcp_connect(tcp_t *t, ip4_t lip, uint16_t lport, ip4_t rip, uint16_t rport, vtime_t now)
{
    tcp_conn_t *c;
    if (tcp_find(t, lip, lport, rip, rport))
        return NULL;
    c = conn_new(t, lip, lport, rip, rport);
    set_state(c, TCPS_SYN_SENT);
    conn_emit(t, c, TH_SYN, c->iss, NULL, 0);
    c->snd_nxt = c->iss + 1;
    arm_rto(c, now);
    return c;
}

long tcp_send(tcp_t *t, tcp_conn_t *c, const uint8_t *data, size_t n, vtime_t now)
{
    if (c->fin_queued)
        return -1;
    switch (c->state) {
    case TCPS_SYN_SENT:
    case TCPS_SYN_RCVD:
    case TCPS_ESTABLISHED:
    case TCPS_CLOSE_WAIT:
        break;
    default:
        return -1;
    }
    bytes_append(&c->sndq, data, n);
    conn_output(t, c, now);
    return (long)n;
}

size_t tcp_read(tcp_t *t, tcp_conn_t *c, uint8_t *out, size_t n)
{
    size_t was_space = rcv_space(c);
    if (n > c->rcvlen)
        n = c->rcvlen;
    memcpy(out, c->rcvbuf, n);
    c->rcvlen -= n;
    if (c->rcvlen)
        memcpy(c->rcvbuf, c->rcvbuf + n, c->rcvlen);
    /* annonce de réouverture si la fenêtre était fermée */
    if (n && was_space == 0 && c->state != TCPS_CLOSED)
        send_ack(t, c);
    return n;
}

int tcp_close(tcp_t *t, tcp_conn_t *c, vtime_t now)
{
    switch (c->state) {
    case TCPS_SYN_SENT:
        set_state(c, TCPS_CLOSED);
        notify(t, c, TCP_EV_CLOSED);
        return 0;
    case TCPS_SYN_RCVD:
    case TCPS_ESTABLISHED:
    case TCPS_CLOSE_WAIT:
        if (!c->fin_queued) {
            c->fin_queued = 1;
            conn_output(t, c, now);
        }
        return 0;
    default:
        return -1;
    }
}

void tcp_abort(tcp_t *t, tcp_conn_t *c, vtime_t now)
{
    (void)now;
    if (c->state != TCPS_CLOSED && c->state != TCPS_SYN_SENT && c->state != TCPS_TIME_WAIT) {
        conn_emit(t, c, TH_RST | TH_ACK, c->snd_nxt, NULL, 0);
        t->rst_out++;
    }
    set_state(c, TCPS_CLOSED);
    notify(t, c, TCP_EV_CLOSED);
}

static void take_peer_options(tcp_t *t, tcp_conn_t *c, const tcp_seg_t *s)
{
    c->peer_mss = s->has_mss && s->mss ? s->mss : TCP_DEFAULT_MSS;
    if (s->has_ws && t->wscale >= 0) {
        c->ws_ok = 1;
        c->snd_ws = s->ws > 14 ? 14 : s->ws;
        c->rcv_ws = (uint8_t)t->wscale;
    }
}

static void passive_open(tcp_t *t, ip4_t src, ip4_t dst, const tcp_seg_t *s, vtime_t now)
{
    tcp_conn_t *c = conn_new(t, dst, s->dport, src, s->sport);
    c->state = TCPS_LISTEN;
    set_state(c, TCPS_SYN_RCVD);
    c->irs = s->seq;
    c->rcv_nxt = s->seq + 1;
    take_peer_options(t, c, s);
    c->snd_wnd = s->win;
    c->snd_wl1 = s->seq;
    c->snd_wl2 = 0;
    c->segs_in++;
    conn_emit(t, c, TH_SYN | TH_ACK, c->iss, NULL, 0);
    c->snd_nxt = c->iss + 1;
    arm_rto(c, now);
}

static void syn_sent_input(tcp_t *t, tcp_conn_t *c, const tcp_seg_t *s, vtime_t now)
{
    int ack_ok = 0;

    if (s->flags & TH_ACK) {
        if (seq_leq(s->ack, c->iss) || seq_gt(s->ack, c->snd_nxt)) {
            if (!(s->flags & TH_RST)) {
                tcp_seg_t r;
                tcp_seg_init(&r);
                r.sport = c->lport;
                r.dport = c->rport;
                r.seq = s->ack;
                r.flags = TH_RST;
                t->rst_out++;
                emit(t, c->lip, c->rip, &r, NULL, 0);
            }
            return;
        }
        ack_ok = 1;
    }
    if (s->flags & TH_RST) {
        if (ack_ok) {
            log_msg(LOG_INFO, "tcp", "conn %d connection refused", c->id);
            set_state(c, TCPS_CLOSED);
            notify(t, c, TCP_EV_RESET);
        }
        return;
    }
    if (!(s->flags & TH_SYN))
        return;
    c->irs = s->seq;
    c->rcv_nxt = s->seq + 1;
    take_peer_options(t, c, s);
    if (!s->has_ws)
        c->ws_ok = 0;
    if (ack_ok) {
        c->snd_una = s->ack;
        c->snd_wnd = s->win;
        c->snd_wl1 = s->seq;
        c->snd_wl2 = s->ack;
        c->rto_deadline = VT_NEVER;
        c->retries = 0;
        c->rto = t->rto_init;
        unsigned out_before = c->segs_out;
        set_state(c, TCPS_ESTABLISHED);
        notify(t, c, TCP_EV_ESTABLISHED);
        if (c->state == TCPS_CLOSED)
            return;
        conn_output(t, c, now);
        if (c->segs_out == out_before)
            send_ack(t, c);
    } else {
        set_state(c, TCPS_SYN_RCVD);
        conn_emit(t, c, TH_SYN | TH_ACK, c->iss, NULL, 0);
        arm_rto(c, now);
    }
}

static int acceptable(const tcp_conn_t *c, const tcp_seg_t *s, uint32_t seglen)
{
    uint32_t wnd = (uint32_t)rcv_space(c);
    uint32_t end = c->rcv_nxt + wnd;

    if (seglen == 0) {
        if (wnd == 0)
            return s->seq == c->rcv_nxt;
        return seq_geq(s->seq, c->rcv_nxt) && seq_lt(s->seq, end);
    }
    if (wnd == 0)
        return 0;
    return (seq_geq(s->seq, c->rcv_nxt) && seq_lt(s->seq, end)) ||
           (seq_geq(s->seq + seglen - 1, c->rcv_nxt) && seq_lt(s->seq + seglen - 1, end));
}

static void process_ack(tcp_t *t, tcp_conn_t *c, const tcp_seg_t *s, vtime_t now)
{
    if (seq_gt(s->ack, c->snd_una) && seq_leq(s->ack, c->snd_nxt)) {
        uint32_t acked = s->ack - c->snd_una;
        if (c->fin_sent && s->ack == c->snd_nxt && !c->fin_acked) {
            c->fin_acked = 1;
            acked--;
        }
        if (acked > c->sndq.len)
            acked = (uint32_t)c->sndq.len;
        bytes_consume(&c->sndq, acked);
        c->snd_una = s->ack;
        c->retries = 0;
        c->rto = t->rto_init;
        c->rto_deadline = c->snd_una != c->snd_nxt ? now + c->rto : VT_NEVER;
        if (acked)
            notify(t, c, TCP_EV_ACKED);
    }
    if (seq_lt(c->snd_wl1, s->seq) || (c->snd_wl1 == s->seq && seq_leq(c->snd_wl2, s->ack))) {
        c->snd_wnd = (uint32_t)s->win << (c->ws_ok ? c->snd_ws : 0);
        c->snd_wl1 = s->seq;
        c->snd_wl2 = s->ack;
    }
}

static void enter_time_wait(tcp_t *t, tcp_conn_t *c, vtime_t now)
{
    set_state(c, TCPS_TIME_WAIT);
    c->rto_deadline = VT_NEVER;
    c->tw_deadline = now + 2 * t->msl;
}

static void established_input(tcp_t *t, tcp_conn_t *c, const tcp_seg_t *s, vtime_t now)
{
    uint32_t seglen = (uint32_t)s->plen + ((s->flags & TH_SYN) ? 1u : 0u) + ((s->flags & TH_FIN) ? 1u : 0u);
    const uint8_t *data = s->payload;
    size_t dlen = s->plen;
    uint32_t seq = s->seq;
    int fin = (s->flags & TH_FIN) != 0;
    int need_ack = 0;
    unsigned out_before = c->segs_out;

    if (!acceptable(c, s, seglen)) {
        if (!(s->flags & TH_RST))
            send_ack(t, c);
        t->dropped++;
        return;
    }
    if (s->flags & TH_RST) {
        log_msg(LOG_INFO, "tcp", "conn %d reset by peer", c->id);
        set_state(c, TCPS_CLOSED);
        notify(t, c, TCP_EV_RESET);
        return;
    }
    if (s->flags & TH_SYN) {
        conn_emit(t, c, TH_RST, c->snd_nxt, NULL, 0);
        t->rst_out++;
        log_msg(LOG_INFO, "tcp", "conn %d SYN in window, reset", c->id);
        set_state(c, TCPS_CLOSED);
        notify(t, c, TCP_EV_RESET);
        return;
    }
    if (!(s->flags & TH_ACK)) {
        t->dropped++;
        return;
    }
    if (c->state == TCPS_SYN_RCVD) {
        if (seq_gt(s->ack, c->snd_una) && seq_leq(s->ack, c->snd_nxt)) {
            c->snd_una = s->ack;
            c->snd_wnd = (uint32_t)s->win << (c->ws_ok ? c->snd_ws : 0);
            c->snd_wl1 = s->seq;
            c->snd_wl2 = s->ack;
            c->rto_deadline = VT_NEVER;
            c->retries = 0;
            c->rto = t->rto_init;
            set_state(c, TCPS_ESTABLISHED);
            notify(t, c, TCP_EV_ESTABLISHED);
        } else {
            tcp_seg_t r;
            tcp_seg_init(&r);
            r.sport = c->lport;
            r.dport = c->rport;
            r.seq = s->ack;
            r.flags = TH_RST;
            t->rst_out++;
            emit(t, c->lip, c->rip, &r, NULL, 0);
            return;
        }
    }
    if (seq_gt(s->ack, c->snd_nxt)) {
        send_ack(t, c);
        t->dropped++;
        return;
    }
    process_ack(t, c, s, now);
    if (c->state == TCPS_CLOSED)
        return;

    switch (c->state) {
    case TCPS_FIN_WAIT_1:
        if (c->fin_acked)
            set_state(c, TCPS_FIN_WAIT_2);
        break;
    case TCPS_CLOSING:
        if (c->fin_acked)
            enter_time_wait(t, c, now);
        break;
    case TCPS_LAST_ACK:
        if (c->fin_acked) {
            set_state(c, TCPS_CLOSED);
            notify(t, c, TCP_EV_CLOSED);
            return;
        }
        break;
    default:
        break;
    }

    /* Données : seulement en séquence ; on retire la partie déjà reçue. */
    if (seq_lt(seq, c->rcv_nxt)) {
        uint32_t skip = c->rcv_nxt - seq;
        if (skip >= dlen) {
            if (dlen)
                need_ack = 1;
            fin = fin && skip == dlen;
            dlen = 0;
        } else {
            data += skip;
            dlen -= skip;
        }
        seq = c->rcv_nxt;
    }
    if (seq != c->rcv_nxt) {
        /* hors séquence : ACK dupliqué */
        send_ack(t, c);
        t->dropped++;
        return;
    }
    if (dlen && (c->state == TCPS_ESTABLISHED || c->state == TCPS_FIN_WAIT_1 || c->state == TCPS_FIN_WAIT_2)) {
        size_t space = rcv_space(c);
        size_t take = dlen < space ? dlen : space;
        memcpy(c->rcvbuf + c->rcvlen, data, take);
        c->rcvlen += take;
        c->rcv_nxt += (uint32_t)take;
        c->bytes_in += take;
        need_ack = 1;
        if (take < dlen)
            fin = 0;
        if (take)
            notify(t, c, TCP_EV_DATA);
        if (c->state == TCPS_CLOSED)
            return;
    }
    if (fin) {
        c->rcv_nxt += 1;
        need_ack = 1;
        switch (c->state) {
        case TCPS_SYN_RCVD:
        case TCPS_ESTABLISHED:
            set_state(c, TCPS_CLOSE_WAIT);
            notify(t, c, TCP_EV_PEER_FIN);
            break;
        case TCPS_FIN_WAIT_1:
            if (c->fin_acked)
                enter_time_wait(t, c, now);
            else
                set_state(c, TCPS_CLOSING);
            break;
        case TCPS_FIN_WAIT_2:
            enter_time_wait(t, c, now);
            notify(t, c, TCP_EV_PEER_FIN);
            break;
        case TCPS_TIME_WAIT:
            c->tw_deadline = now + 2 * t->msl;
            break;
        default:
            break;
        }
        if (c->state == TCPS_CLOSED)
            return;
    }
    conn_output(t, c, now);
    if (need_ack && c->segs_out == out_before)
        send_ack(t, c);
}

void tcp_input(tcp_t *t, ip4_t src, ip4_t dst, const uint8_t *p, size_t len, vtime_t now)
{
    tcp_seg_t s;
    tcp_conn_t *c;
    int rc = tcp_parse(p, len, src, dst, &s);

    t->segs_in++;
    if (rc != TCP_OK) {
        if (rc == TCP_ECKSUM)
            t->bad_cksum++;
        t->dropped++;
        log_msg(LOG_INFO, "tcp", "drop: %s", tcp_strerror(rc));
        return;
    }
    c = tcp_find(t, dst, s.dport, src, s.sport);
    if (!c) {
        if (tcp_is_listening(t, s.dport) && !(s.flags & (TH_RST | TH_ACK)) && (s.flags & TH_SYN)) {
            passive_open(t, src, dst, &s, now);
            return;
        }
        if (tcp_is_listening(t, s.dport) && (s.flags & TH_RST)) {
            t->dropped++;
            return;
        }
        send_reset(t, src, dst, &s);
        return;
    }
    c->segs_in++;
    if (c->state == TCPS_SYN_SENT)
        syn_sent_input(t, c, &s, now);
    else
        established_input(t, c, &s, now);
    reap(t);
}

static void retransmit(tcp_t *t, tcp_conn_t *c, vtime_t now)
{
    if (c->retries >= t->max_retries) {
        log_msg(LOG_INFO, "tcp", "conn %d retransmission timeout", c->id);
        if (c->state != TCPS_SYN_SENT) {
            conn_emit(t, c, TH_RST | TH_ACK, c->snd_nxt, NULL, 0);
            t->rst_out++;
        }
        set_state(c, TCPS_CLOSED);
        notify(t, c, TCP_EV_TIMEOUT);
        return;
    }
    c->retries++;
    c->rto *= 2;
    if (c->rto > t->rto_max)
        c->rto = t->rto_max;
    c->retrans++;
    t->retrans++;
    log_msg(LOG_INFO, "tcp", "conn %d retransmit #%d (next rto %llu ms)", c->id, c->retries,
            (unsigned long long)(c->rto / 1000));
    if (c->state == TCPS_SYN_SENT) {
        conn_emit(t, c, TH_SYN, c->iss, NULL, 0);
    } else if (c->state == TCPS_SYN_RCVD) {
        conn_emit(t, c, TH_SYN | TH_ACK, c->iss, NULL, 0);
    } else {
        size_t flight = data_in_flight(c);
        size_t n = flight;
        uint8_t flags = TH_ACK;
        if (n > eff_mss(t, c))
            n = eff_mss(t, c);
        if (flight == 0 && c->sndq.len > 0 && c->snd_wnd == 0) {
            /* sonde de fenêtre : un octet au-delà de la fenêtre */
            n = 1;
            c->snd_nxt += 1;
        }
        if (n == flight && c->fin_sent && !c->fin_acked)
            flags |= TH_FIN;
        if (n)
            flags |= TH_PSH;
        conn_emit(t, c, flags, c->snd_una, c->sndq.data, n);
    }
    c->rto_deadline = now + c->rto;
}

void tcp_timer(tcp_t *t, vtime_t now)
{
    tcp_conn_t *c;
    for (c = t->conns; c; c = c->next) {
        if (c->state == TCPS_TIME_WAIT && c->tw_deadline <= now) {
            set_state(c, TCPS_CLOSED);
            notify(t, c, TCP_EV_CLOSED);
            continue;
        }
        if (c->state != TCPS_CLOSED && c->rto_deadline <= now)
            retransmit(t, c, now);
    }
    reap(t);
}

vtime_t tcp_next_deadline(const tcp_t *t)
{
    const tcp_conn_t *c;
    vtime_t d = VT_NEVER;
    for (c = t->conns; c; c = c->next) {
        if (c->state == TCPS_CLOSED)
            continue;
        if (c->rto_deadline < d)
            d = c->rto_deadline;
        if (c->state == TCPS_TIME_WAIT && c->tw_deadline < d)
            d = c->tw_deadline;
    }
    return d;
}

void tcp_dump(const tcp_t *t, FILE *f)
{
    const tcp_conn_t *c;
    for (c = t->conns; c; c = c->next) {
        char name[64];
        conn_name(c, name, sizeof name);
        fprintf(f, "  conn %d %s %s snd_una=%u snd_nxt=%u rcv_nxt=%u wnd=%u sndq=%zu rcvq=%zu in=%u out=%u rexmit=%u\n",
                c->id, name, tcp_state_name(c->state), c->snd_una - c->iss, c->snd_nxt - c->iss,
                c->rcv_nxt - c->irs, c->snd_wnd, c->sndq.len, c->rcvlen, c->segs_in, c->segs_out, c->retrans);
    }
}
