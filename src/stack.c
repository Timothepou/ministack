#include "stack.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "arp.h"
#include "buf.h"
#include "cksum.h"
#include "dns.h"
#include "eth.h"
#include "icmp.h"
#include "ipv4.h"
#include "log.h"
#include "pktscript.h"
#include "udp.h"
#include "util.h"

#define PKT_MAX 65600

static void host_tcp_out(void *ctx, ip4_t src, ip4_t dst, const uint8_t *seg, size_t len);
static void host_tcp_event(void *ctx, tcp_conn_t *c, int ev);

/* ------------------------------------------------------------------------ */
/* Initialisation                                                            */
/* ------------------------------------------------------------------------ */

void host_init(host_t *h, host_out_fn out, void *ctx)
{
    memset(h, 0, sizeof *h);
    strcpy(h->name, "host");
    h->mtu = ETH_MTU;
    h->ttl = 64;
    h->icmp_echo = 1;
    h->icmp_errors = 1;
    h->dns_ttl = 300;
    h->arp_retry = VT_SEC(1);
    h->arp_tries = 3;
    h->out = out;
    h->out_ctx = ctx;
    rt_init(&h->rt);
    reasm_init(&h->reasm, REASM_DEFAULT_TIMEOUT);
    tcp_init(&h->tcp, host_tcp_out, host_tcp_event, h);
    arp_cache_reset();
    ip4_set_next_id(1);
    clock_reset();
}

void host_free(host_t *h)
{
    int i;
    for (i = 0; i < h->npending; i++)
        free(h->pending[i].pkt);
    h->npending = 0;
    reasm_free(&h->reasm);
    tcp_free(&h->tcp);
}

/* ------------------------------------------------------------------------ */
/* Configuration                                                             */
/* ------------------------------------------------------------------------ */

static int cfg_fail(char *err, size_t errcap, const cfg_entry_t *e, const char *msg)
{
    if (e)
        snprintf(err, errcap, "line %d: [%s] %s: %s", e->line, e->section, e->key, msg);
    else
        snprintf(err, errcap, "%s", msg);
    return -1;
}

static const cfg_entry_t *entry(config_t *c, const char *sec, const char *key)
{
    int it = 0;
    const cfg_entry_t *e, *last = NULL;
    while ((e = config_next(c, sec, key, &it)) != NULL)
        last = e;
    config_mark(c, sec, key);
    return last;
}

static int cfg_time(config_t *c, const char *sec, const char *key, vtime_t *out, char *err, size_t errcap)
{
    const cfg_entry_t *e = entry(c, sec, key);
    uint64_t v;
    if (!e)
        return 0;
    if (parse_time(e->value, &v) != 0)
        return cfg_fail(err, errcap, e, "bad time value");
    *out = v;
    return 0;
}

static int cfg_u32(config_t *c, const char *sec, const char *key, uint32_t *out, uint32_t min, uint32_t max,
                   char *err, size_t errcap)
{
    const cfg_entry_t *e = entry(c, sec, key);
    uint32_t v;
    if (!e)
        return 0;
    if (parse_u32(e->value, &v) != 0 || v < min || v > max)
        return cfg_fail(err, errcap, e, "bad or out of range integer");
    *out = v;
    return 0;
}

static int cfg_bool(config_t *c, const char *sec, const char *key, int *out, char *err, size_t errcap)
{
    const cfg_entry_t *e = entry(c, sec, key);
    int v;
    if (!e)
        return 0;
    v = config_get_bool(c, sec, key, -1);
    if (v < 0)
        return cfg_fail(err, errcap, e, "expected on/off");
    *out = v;
    return 0;
}

/* Liste de ports "7, 9 13" */
static int cfg_ports(config_t *c, const char *sec, const char *key, uint16_t *ports, int *n, int max, char *err,
                     size_t errcap)
{
    int it = 0;
    const cfg_entry_t *e;
    while ((e = config_next(c, sec, key, &it)) != NULL) {
        char buf[CFG_VALUE_LEN];
        char *p = buf;
        strcpy(buf, e->value);
        while (*p) {
            char *start;
            uint32_t v;
            while (*p == ',' || isspace((unsigned char)*p))
                p++;
            if (!*p)
                break;
            start = p;
            while (*p && *p != ',' && !isspace((unsigned char)*p))
                p++;
            if (*p)
                *p++ = '\0';
            if (parse_u32(start, &v) != 0 || v == 0 || v > 65535)
                return cfg_fail(err, errcap, e, "bad port");
            if (*n >= max)
                return cfg_fail(err, errcap, e, "too many ports");
            ports[(*n)++] = (uint16_t)v;
        }
    }
    config_mark(c, sec, key);
    return 0;
}

static int split2(const char *s, char *a, size_t acap, char *b, size_t bcap)
{
    const char *p = s;
    size_t n;
    while (*p && !isspace((unsigned char)*p))
        p++;
    n = (size_t)(p - s);
    if (!n || n >= acap)
        return -1;
    memcpy(a, s, n);
    a[n] = '\0';
    while (*p && isspace((unsigned char)*p))
        p++;
    if (!*p || strlen(p) >= bcap)
        return -1;
    strcpy(b, p);
    return 0;
}

static int configure_host(host_t *h, config_t *c, char *err, size_t errcap)
{
    const cfg_entry_t *e;
    int mtu, ttl;

    e = entry(c, "host", "name");
    if (e)
        str_copy(h->name, e->value, sizeof h->name);
    e = entry(c, "host", "mac");
    if (!e)
        return cfg_fail(err, errcap, NULL, "missing [host] mac");
    if (mac_parse(e->value, &h->mac) != 0 || mac_is_multicast(&h->mac))
        return cfg_fail(err, errcap, e, "bad unicast MAC address");
    e = entry(c, "host", "ip");
    if (!e)
        return cfg_fail(err, errcap, NULL, "missing [host] ip");
    if (cidr_parse(e->value, &h->ip, &h->plen) != 0 || h->plen == 0 || h->plen > 30)
        return cfg_fail(err, errcap, e, "expected ADDRESS/PREFIX (prefix 1..30)");
    mtu = config_get_int(c, "host", "mtu", ETH_MTU);
    entry(c, "host", "mtu");
    if (mtu < 68 || mtu > ETH_MTU)
        return cfg_fail(err, errcap, entry(c, "host", "mtu"), "MTU must be in 68..1500");
    h->mtu = mtu;
    ttl = config_get_int(c, "host", "ttl", 64);
    entry(c, "host", "ttl");
    if (ttl < 1 || ttl > 255)
        return cfg_fail(err, errcap, entry(c, "host", "ttl"), "TTL must be in 1..255");
    h->ttl = (uint8_t)ttl;
    if (cfg_bool(c, "host", "forwarding", &h->forwarding, err, errcap))
        return -1;
    rt_add(&h->rt, h->ip, h->plen, 0, "eth0", 0);
    e = entry(c, "host", "gateway");
    if (e) {
        ip4_t gw;
        if (ip4_aton(e->value, &gw) != 0)
            return cfg_fail(err, errcap, e, "bad gateway address");
        if (!ip4_in_prefix(gw, h->ip, h->plen))
            return cfg_fail(err, errcap, e, "gateway is not on the local network");
        rt_add(&h->rt, 0, 0, gw, "eth0", 0);
    }
    return 0;
}

static int configure_arp(host_t *h, config_t *c, char *err, size_t errcap)
{
    const cfg_entry_t *e;
    int it = 0;
    vtime_t timeout = VT_SEC(60);
    uint32_t tries = (uint32_t)h->arp_tries;

    while ((e = config_next(c, "arp", "static", &it)) != NULL) {
        char ips[CFG_VALUE_LEN], macs[CFG_VALUE_LEN];
        ip4_t ip;
        mac_t mac;
        if (split2(e->value, ips, sizeof ips, macs, sizeof macs) != 0 || ip4_aton(ips, &ip) != 0 ||
            mac_parse(macs, &mac) != 0)
            return cfg_fail(err, errcap, e, "expected 'IP MAC'");
        if (arp_cache_add_static(ip, &mac) != 0)
            return cfg_fail(err, errcap, e, "ARP cache full");
    }
    config_mark(c, "arp", "static");
    if (cfg_time(c, "arp", "timeout", &timeout, err, errcap))
        return -1;
    if (timeout == 0)
        return cfg_fail(err, errcap, entry(c, "arp", "timeout"), "timeout must be positive");
    arp_cache_set_timeout(timeout);
    if (cfg_time(c, "arp", "retry", &h->arp_retry, err, errcap))
        return -1;
    if (h->arp_retry < VT_MS(1))
        return cfg_fail(err, errcap, entry(c, "arp", "retry"), "retry must be at least 0.001");
    if (cfg_u32(c, "arp", "tries", &tries, 1, 10, err, errcap))
        return -1;
    h->arp_tries = (int)tries;
    return 0;
}

static int configure_routes(host_t *h, config_t *c, char *err, size_t errcap)
{
    const cfg_entry_t *e;
    int it = 0;
    while ((e = config_next(c, "route", "add", &it)) != NULL) {
        char msg[160];
        const route_t *r;
        int i;
        if (rt_parse_line(&h->rt, e->value, msg, sizeof msg) != RT_OK)
            return cfg_fail(err, errcap, e, msg);
        /* la passerelle doit être joignable directement */
        r = NULL;
        for (i = 0; i < h->rt.n; i++)
            r = &h->rt.r[i];
        if (r && r->gw && !ip4_in_prefix(r->gw, h->ip, h->plen))
            return cfg_fail(err, errcap, e, "gateway is not on the local network");
    }
    config_mark(c, "route", "add");
    return 0;
}

static int configure_tcp(host_t *h, config_t *c, char *err, size_t errcap)
{
    uint16_t ports[TCP_MAX_LISTEN];
    int n = 0, i, mss, wscale;
    long rcvbuf;
    uint32_t retries = (uint32_t)h->tcp.max_retries;
    vtime_t msl = h->tcp.msl;

    if (cfg_ports(c, "tcp", "listen", ports, &n, TCP_MAX_LISTEN, err, errcap))
        return -1;
    for (i = 0; i < n; i++)
        tcp_listen(&h->tcp, ports[i]);
    if (cfg_u32(c, "tcp", "iss", &h->tcp.iss_base, 0, 0xffffffffu, err, errcap))
        return -1;
    mss = config_get_int(c, "tcp", "mss", 1460);
    if (mss < 64 || mss > 65495)
        return cfg_fail(err, errcap, entry(c, "tcp", "mss"), "MSS must be in 64..65495");
    entry(c, "tcp", "mss");
    h->tcp.mss = (uint16_t)mss;
    rcvbuf = config_get_int(c, "tcp", "rcvbuf", 8192);
    if (rcvbuf < 1 || rcvbuf > 1048576)
        return cfg_fail(err, errcap, entry(c, "tcp", "rcvbuf"), "rcvbuf must be in 1..1048576");
    entry(c, "tcp", "rcvbuf");
    h->tcp.rcvbuf = (size_t)rcvbuf;
    wscale = config_get_int(c, "tcp", "wscale", -1);
    if (wscale < -1 || wscale > 14)
        return cfg_fail(err, errcap, entry(c, "tcp", "wscale"), "wscale must be in -1..14");
    entry(c, "tcp", "wscale");
    h->tcp.wscale = wscale;
    if (cfg_time(c, "tcp", "rto", &h->tcp.rto_init, err, errcap))
        return -1;
    if (h->tcp.rto_init < VT_MS(1))
        return cfg_fail(err, errcap, entry(c, "tcp", "rto"), "rto must be at least 0.001");
    if (cfg_u32(c, "tcp", "retries", &retries, 0, 20, err, errcap))
        return -1;
    h->tcp.max_retries = (int)retries;
    if (cfg_time(c, "tcp", "msl", &msl, err, errcap))
        return -1;
    h->tcp.msl = msl;
    return 0;
}

static int configure_services(host_t *h, config_t *c, char *err, size_t errcap)
{
    const cfg_entry_t *e;
    int it = 0;
    uint32_t v;
    vtime_t t;

    if (cfg_bool(c, "icmp", "echo", &h->icmp_echo, err, errcap) ||
        cfg_bool(c, "icmp", "errors", &h->icmp_errors, err, errcap))
        return -1;
    if (cfg_ports(c, "udp", "echo", h->udp_echo, &h->nudp_echo, HOST_MAX_PORTS, err, errcap) ||
        cfg_ports(c, "udp", "discard", h->udp_discard, &h->nudp_discard, HOST_MAX_PORTS, err, errcap))
        return -1;
    while ((e = config_next(c, "dns", "record", &it)) != NULL) {
        char name[CFG_VALUE_LEN], rest[CFG_VALUE_LEN], type[CFG_VALUE_LEN], addr[CFG_VALUE_LEN];
        dns_record_t *r;
        if (h->ndns >= HOST_MAX_DNS)
            return cfg_fail(err, errcap, e, "too many records");
        r = &h->dns[h->ndns];
        if (split2(e->value, name, sizeof name, rest, sizeof rest) != 0 ||
            split2(rest, type, sizeof type, addr, sizeof addr) != 0 || !str_ieq(type, "A") ||
            ip4_aton(addr, &r->addr) != 0 || strlen(name) >= sizeof r->name)
            return cfg_fail(err, errcap, e, "expected 'NAME A ADDRESS'");
        strcpy(r->name, name);
        h->ndns++;
    }
    config_mark(c, "dns", "record");
    v = h->dns_ttl;
    if (cfg_u32(c, "dns", "ttl", &v, 0, 0x7fffffff, err, errcap))
        return -1;
    h->dns_ttl = v;

    e = entry(c, "ping", "target");
    if (e) {
        uint32_t count = 3, id = 0x4d53, size = 32;
        h->ping.enabled = 1;
        if (ip4_aton(e->value, &h->ping.target) != 0)
            return cfg_fail(err, errcap, e, "bad address");
        if (cfg_u32(c, "ping", "count", &count, 1, HOST_MAX_PING, err, errcap) ||
            cfg_u32(c, "ping", "id", &id, 0, 0xffff, err, errcap) ||
            cfg_u32(c, "ping", "size", &size, 0, 1472, err, errcap))
            return -1;
        h->ping.count = (int)count;
        h->ping.id = (uint16_t)id;
        h->ping.size = (int)size;
        h->ping.interval = VT_SEC(1);
        h->ping.next = 0;
        if (cfg_time(c, "ping", "interval", &h->ping.interval, err, errcap) ||
            cfg_time(c, "ping", "start", &h->ping.next, err, errcap))
            return -1;
    }

    e = entry(c, "client", "connect");
    if (e) {
        char ips[CFG_VALUE_LEN];
        const char *colon = strchr(e->value, ':');
        uint32_t port, lport = 40000;
        long n;
        if (!colon || (size_t)(colon - e->value) >= sizeof ips)
            return cfg_fail(err, errcap, e, "expected IP:PORT");
        memcpy(ips, e->value, (size_t)(colon - e->value));
        ips[colon - e->value] = '\0';
        if (ip4_aton(ips, &h->client.rip) != 0 || parse_u32(colon + 1, &port) != 0 || port == 0 || port > 65535)
            return cfg_fail(err, errcap, e, "expected IP:PORT");
        h->client.rport = (uint16_t)port;
        if (cfg_u32(c, "client", "lport", &lport, 1, 65535, err, errcap))
            return -1;
        h->client.lport = (uint16_t)lport;
        t = 0;
        if (cfg_time(c, "client", "start", &t, err, errcap))
            return -1;
        h->client.start = t;
        e = entry(c, "client", "send");
        if (e) {
            char quoted[CFG_VALUE_LEN + 2];
            snprintf(quoted, sizeof quoted, "\"%s\"", e->value);
            n = pktscript_data(e->value[0] == '"' || str_startswith(e->value, "hex:") ||
                                       str_startswith(e->value, "fill:")
                                   ? e->value
                                   : quoted,
                               h->client.data, sizeof h->client.data);
            if (n < 0)
                return cfg_fail(err, errcap, e, "bad data");
            h->client.dlen = (size_t)n;
        }
        h->client.enabled = 1;
    }

    t = h->reasm.timeout;
    if (cfg_time(c, "reasm", "timeout", &t, err, errcap))
        return -1;
    h->reasm.timeout = t;
    return 0;
}

int host_configure(host_t *h, config_t *c, char *err, size_t errcap)
{
    const cfg_entry_t *e;
    const char *lv;

    if (configure_host(h, c, err, errcap) || configure_arp(h, c, err, errcap) ||
        configure_routes(h, c, err, errcap) || configure_tcp(h, c, err, errcap) ||
        configure_services(h, c, err, errcap))
        return -1;
    lv = config_get(c, "log", "level");
    config_mark(c, "log", "level");
    if (lv) {
        int l = log_level_parse(lv);
        if (l < 0)
            return cfg_fail(err, errcap, entry(c, "log", "level"), "expected error, warn, info or debug");
        log_set_level(l);
    }
    e = config_first_unused(c);
    if (e) {
        snprintf(err, errcap, "line %d: unknown key '%s' in section [%s]", e->line, e->key, e->section);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Émission                                                                  */
/* ------------------------------------------------------------------------ */

static void link_send(host_t *h, const mac_t *dst, uint16_t type, const uint8_t *payload, size_t len)
{
    static uint8_t frame[ETH_HLEN + PKT_MAX];
    size_t n = eth_build(frame, sizeof frame, dst, &h->mac, type);
    memcpy(frame + n, payload, len);
    n = eth_pad(frame, n + len, sizeof frame);
    h->st.tx_frames++;
    h->st.tx_bytes += (unsigned)n;
    if (h->out)
        h->out(h->out_ctx, h->now, frame, n);
}

static void send_arp(host_t *h, uint16_t op, const mac_t *eth_dst, const mac_t *tha, ip4_t tpa)
{
    arp_pkt_t a;
    uint8_t buf[ARP_LEN];
    char desc[96];
    arp_make(&a, op, &h->mac, h->ip, tha, tpa);
    arp_build(buf, sizeof buf, &a);
    arp_describe(&a, desc, sizeof desc);
    log_msg(LOG_INFO, "arp", "send %s", desc);
    h->st.arp_tx++;
    link_send(h, eth_dst, ETHERTYPE_ARP, buf, sizeof buf);
}

static arpreq_t *arpreq_find(host_t *h, ip4_t ip)
{
    int i;
    for (i = 0; i < HOST_MAX_ARPREQ; i++)
        if (h->arpreq[i].active && h->arpreq[i].ip == ip)
            return &h->arpreq[i];
    return NULL;
}

static int is_local_broadcast(const host_t *h, ip4_t a)
{
    ip4_t mask = ip4_netmask(h->plen);
    return a == IP4_BROADCAST || (a == ((h->ip & mask) | ~mask));
}

static void resolve_and_send(host_t *h, ip4_t nexthop, const uint8_t *pkt, size_t len)
{
    mac_t mac;
    arpreq_t *rq;
    pending_t *p;
    int i;

    if (is_local_broadcast(h, nexthop)) {
        link_send(h, &MAC_BROADCAST, ETHERTYPE_IPV4, pkt, len);
        return;
    }
    if (arp_cache_lookup(nexthop, &mac, h->now)) {
        link_send(h, &mac, ETHERTYPE_IPV4, pkt, len);
        return;
    }
    if (h->npending >= HOST_MAX_PENDING) {
        log_msg(LOG_INFO, "arp", "queue full, dropping packet for %s", ip4_ntoa(nexthop));
        h->st.rx_dropped++;
        return;
    }
    p = &h->pending[h->npending++];
    p->nexthop = nexthop;
    p->pkt = xmalloc(len);
    memcpy(p->pkt, pkt, len);
    p->len = len;
    if (arpreq_find(h, nexthop))
        return;
    rq = NULL;
    for (i = 0; i < HOST_MAX_ARPREQ; i++) {
        if (!h->arpreq[i].active) {
            rq = &h->arpreq[i];
            break;
        }
    }
    if (!rq) {
        log_msg(LOG_INFO, "arp", "too many pending resolutions for %s", ip4_ntoa(nexthop));
        free(p->pkt);
        h->npending--;
        return;
    }
    rq->active = 1;
    rq->ip = nexthop;
    rq->tries = 1;
    rq->next_try = h->now + h->arp_retry;
    send_arp(h, ARP_OP_REQUEST, &MAC_BROADCAST, &MAC_ZERO, nexthop);
}

/* Retire de la file les paquets vers ip ; les envoie si send, sinon les jette. Renvoie leur nombre. */
static int flush_pending(host_t *h, ip4_t ip, int send)
{
    int i, j = 0, n = 0;
    mac_t mac;
    int have = send && arp_cache_lookup(ip, &mac, h->now);

    for (i = 0; i < h->npending; i++) {
        pending_t *p = &h->pending[i];
        if (p->nexthop == ip) {
            if (have)
                link_send(h, &mac, ETHERTYPE_IPV4, p->pkt, p->len);
            free(p->pkt);
            n++;
        } else {
            h->pending[j++] = *p;
        }
    }
    h->npending = j;
    return n;
}

struct frag_ctx {
    host_t *h;
    ip4_t nexthop;
};

static int frag_emit(void *ctx, const uint8_t *pkt, size_t len)
{
    struct frag_ctx *fc = ctx;
    fc->h->st.ip_frag_out++;
    resolve_and_send(fc->h, fc->nexthop, pkt, len);
    return 0;
}

/* Envoie un datagramme complet vers nexthop, en le fragmentant si besoin. Renvoie le code FRAG_*. */
static int ip_send_raw(host_t *h, const uint8_t *pkt, size_t len, ip4_t nexthop)
{
    struct frag_ctx fc;
    int rc;
    if (len <= (size_t)h->mtu) {
        resolve_and_send(h, nexthop, pkt, len);
        return 1;
    }
    fc.h = h;
    fc.nexthop = nexthop;
    rc = ip4_fragment(pkt, len, (size_t)h->mtu, frag_emit, &fc);
    if (rc > 0)
        log_msg(LOG_INFO, "frag", "datagram of %zu bytes sent in %d fragments", len, rc);
    return rc;
}

static int ip_output(host_t *h, ip4_t dst, uint8_t proto, const uint8_t *l4, size_t l4len, int df)
{
    static uint8_t pkt[PKT_MAX];
    ip4_hdr_t ih;
    ip4_t nexthop;
    size_t hlen;
    int rc;

    if (rt_nexthop(&h->rt, dst, &nexthop, NULL) != RT_OK) {
        log_msg(LOG_INFO, "ip", "no route to %s", ip4_ntoa(dst));
        h->st.no_route++;
        return -1;
    }
    if (l4len + IP4_HLEN > IP4_MAX_LEN)
        return -1;
    ip4_hdr_init(&ih, h->ip, dst, proto, h->ttl, l4len);
    ih.id = ip4_next_id();
    if (df)
        ih.frag = IP4_DF;
    hlen = ip4_build_hdr(pkt, sizeof pkt, &ih);
    memcpy(pkt + hlen, l4, l4len);
    rc = ip_send_raw(h, pkt, hlen + l4len, nexthop);
    if (rc < 0) {
        log_msg(LOG_INFO, "ip", "cannot send to %s: %s", ip4_ntoa(dst), frag_strerror(rc));
        return -1;
    }
    return 0;
}

/* Erreur ICMP en réponse au datagramme orig (RFC 1122 §3.2.2). */
static void icmp_error(host_t *h, const uint8_t *orig, size_t orig_len, uint8_t type, uint8_t code, uint32_t rest)
{
    static uint8_t msg[IP4_MAX_HLEN + 8 + ICMP_HLEN];
    ip4_hdr_t oh;
    size_t n;

    if (!h->icmp_errors)
        return;
    if (ip4_parse(orig, orig_len, &oh, 0) != IP4_OK)
        return;
    if (ip4_frag_offset(&oh) != 0)
        return;
    if (oh.src == 0 || is_local_broadcast(h, oh.src) || (oh.src >> 28) == 0xe)
        return;
    if (is_local_broadcast(h, oh.dst) || (oh.dst >> 28) == 0xe)
        return;
    if (oh.proto == IPP_ICMP) {
        size_t hl = (size_t)oh.ihl * 4;
        if (orig_len > hl && icmp_is_error(orig[hl]))
            return;
    }
    n = icmp_build_error(msg, sizeof msg, type, code, rest, orig, orig_len);
    if (!n)
        return;
    log_msg(LOG_INFO, "icmp", "send %s to %s", icmp_type_name(type, code), ip4_ntoa(oh.src));
    h->st.icmp_tx++;
    ip_output(h, oh.src, IPP_ICMP, msg, n, 0);
}

/* ------------------------------------------------------------------------ */
/* Réception                                                                 */
/* ------------------------------------------------------------------------ */

static void arp_input(host_t *h, const uint8_t *p, size_t len)
{
    arp_pkt_t a;
    char desc[96];
    int merged;
    int rc = arp_parse(p, len, &a);

    h->st.arp_rx++;
    if (rc != ARP_OK) {
        log_msg(LOG_INFO, "drop", "malformed ARP packet");
        h->st.rx_dropped++;
        return;
    }
    arp_describe(&a, desc, sizeof desc);
    log_msg(LOG_INFO, "arp", "recv %s", desc);
    if (a.spa == h->ip && !mac_eq(&a.sha, &h->mac)) {
        char m[MAC_STRLEN];
        mac_format(&a.sha, m);
        log_msg(LOG_WARN, "arp", "address conflict: %s claims %s", m, ip4_ntoa(h->ip));
        return;
    }
    merged = a.spa != 0 && arp_cache_update(a.spa, &a.sha, h->now, 1) >= 0;
    if (a.tpa != h->ip) {
        if (merged && arpreq_find(h, a.spa)) {
            arpreq_find(h, a.spa)->active = 0;
            flush_pending(h, a.spa, 1);
        }
        return;
    }
    if (!merged && a.spa != 0)
        arp_cache_update(a.spa, &a.sha, h->now, 0);
    if (a.op == ARP_OP_REQUEST)
        send_arp(h, ARP_OP_REPLY, &a.sha, &a.sha, a.spa);
    if (a.spa != 0 && arpreq_find(h, a.spa)) {
        int n;
        arpreq_find(h, a.spa)->active = 0;
        n = flush_pending(h, a.spa, 1);
        if (n)
            log_msg(LOG_INFO, "arp", "resolved %s, sent %d queued packet(s)", ip4_ntoa(a.spa), n);
    }
}

static void ping_reply(host_t *h, ip4_t from, const icmp_msg_t *m)
{
    uint16_t seq = icmp_echo_seq(m);
    char t[32];
    if (!h->ping.enabled || icmp_echo_id(m) != h->ping.id || seq == 0 || seq > h->ping.sent)
        return;
    h->ping.received++;
    format_time(h->now - h->ping.sent_at[seq - 1], t, sizeof t);
    log_msg(LOG_INFO, "ping", "reply from %s seq=%u bytes=%zu time=%s", ip4_ntoa(from), seq, m->plen, t);
}

static void icmp_input(host_t *h, const ip4_hdr_t *ih, const uint8_t *p, size_t len, int to_bcast)
{
    static uint8_t reply[PKT_MAX];
    icmp_msg_t m;
    int rc = icmp_parse(p, len, &m);

    h->st.icmp_rx++;
    if (rc != ICMP_OK) {
        log_msg(LOG_INFO, "drop", "ICMP from %s: %s", ip4_ntoa(ih->src),
                rc == ICMP_ECKSUM ? "bad checksum" : "truncated");
        if (rc == ICMP_ECKSUM)
            h->st.bad_cksum++;
        h->st.rx_dropped++;
        return;
    }
    switch (m.type) {
    case ICMP_ECHO_REQUEST: {
        size_t n;
        log_msg(LOG_INFO, "icmp", "echo request from %s id=%u seq=%u", ip4_ntoa(ih->src), icmp_echo_id(&m),
                icmp_echo_seq(&m));
        if (!h->icmp_echo || to_bcast)
            return;
        n = icmp_build_echo(reply, sizeof reply, 1, icmp_echo_id(&m), icmp_echo_seq(&m), m.payload, m.plen);
        h->st.icmp_tx++;
        ip_output(h, ih->src, IPP_ICMP, reply, n, 0);
        break;
    }
    case ICMP_ECHO_REPLY:
        ping_reply(h, ih->src, &m);
        break;
    default:
        log_msg(LOG_INFO, "icmp", "%s from %s", icmp_type_name(m.type, m.code), ip4_ntoa(ih->src));
        break;
    }
}

static int port_in(const uint16_t *ports, int n, uint16_t p)
{
    int i;
    for (i = 0; i < n; i++)
        if (ports[i] == p)
            return 1;
    return 0;
}

static void dns_serve(host_t *h, const ip4_hdr_t *ih, const udp_hdr_t *u)
{
    static uint8_t resp[1024], l4[1100];
    dns_msg_t *q = xmalloc(sizeof *q);
    ip4_t answers[HOST_MAX_DNS];
    int nans = 0, known = 0, rcode, i, rc;
    size_t n;
    char desc[512];

    h->st.dns_queries++;
    rc = dns_parse(u->payload, u->plen, q);
    if (rc != DNS_OK || (q->flags & DNS_F_QR)) {
        log_msg(LOG_INFO, "dns", "ignoring bad message from %s: %s", ip4_ntoa(ih->src),
                rc != DNS_OK ? dns_strerror(rc) : "not a query");
        free(q);
        return;
    }
    if (q->nq != 1) {
        rcode = DNS_RCODE_FORMERR;
    } else {
        for (i = 0; i < h->ndns; i++) {
            if (dns_name_eq(h->dns[i].name, q->q[0].name)) {
                known = 1;
                if (q->q[0].type == DNS_T_A || q->q[0].type == DNS_T_ANY)
                    answers[nans++] = h->dns[i].addr;
            }
        }
        rcode = known ? DNS_RCODE_NOERROR : DNS_RCODE_NXDOMAIN;
    }
    dns_describe(q, desc, sizeof desc);
    log_msg(LOG_INFO, "dns", "%s from %s -> %s, %d answer(s)", desc, ip4_ntoa(ih->src), dns_rcode_name(rcode), nans);
    n = dns_build_response(resp, sizeof resp, q, rcode, answers, nans, h->dns_ttl);
    free(q);
    if (!n)
        return;
    n = udp_build(l4, sizeof l4, h->ip, ih->src, u->dport, u->sport, resp, n, 1);
    h->st.udp_tx++;
    ip_output(h, ih->src, IPP_UDP, l4, n, 0);
}

static void udp_input(host_t *h, const ip4_hdr_t *ih, const uint8_t *pkt, size_t pktlen, const uint8_t *p,
                      size_t len, int to_bcast)
{
    static uint8_t reply[PKT_MAX];
    udp_hdr_t u;
    int rc = udp_parse(p, len, ih->src, ih->dst, &u);

    h->st.udp_rx++;
    if (rc != UDP_OK) {
        log_msg(LOG_INFO, "drop", "UDP from %s: %s", ip4_ntoa(ih->src), udp_strerror(rc));
        if (rc == UDP_ECKSUM)
            h->st.bad_cksum++;
        h->st.rx_dropped++;
        return;
    }
    log_msg(LOG_INFO, "udp", "%s:%u -> port %u, %zu bytes", ip4_ntoa(ih->src), u.sport, u.dport, u.plen);
    if (port_in(h->udp_echo, h->nudp_echo, u.dport)) {
        size_t n;
        if (to_bcast)
            return;
        n = udp_build(reply, sizeof reply, h->ip, ih->src, u.dport, u.sport, u.payload, u.plen, 1);
        h->st.udp_tx++;
        ip_output(h, ih->src, IPP_UDP, reply, n, 0);
        return;
    }
    if (port_in(h->udp_discard, h->nudp_discard, u.dport))
        return;
    if (u.dport == DNS_PORT && h->ndns > 0 && !to_bcast) {
        dns_serve(h, ih, &u);
        return;
    }
    if (!to_bcast)
        icmp_error(h, pkt, pktlen, ICMP_DEST_UNREACH, ICMP_PORT_UNREACH, 0);
}

static void deliver(host_t *h, const uint8_t *pkt, size_t len, const ip4_hdr_t *ih, int to_bcast)
{
    size_t hlen = (size_t)ih->ihl * 4;
    const uint8_t *l4 = pkt + hlen;
    size_t l4len = ih->total_len - hlen;

    (void)len;

    switch (ih->proto) {
    case IPP_ICMP:
        icmp_input(h, ih, l4, l4len, to_bcast);
        break;
    case IPP_UDP:
        udp_input(h, ih, pkt, ih->total_len, l4, l4len, to_bcast);
        break;
    case IPP_TCP:
        h->st.tcp_rx++;
        if (to_bcast) {
            log_msg(LOG_INFO, "drop", "TCP to broadcast address");
            h->st.rx_dropped++;
            break;
        }
        tcp_input(&h->tcp, ih->src, ih->dst, l4, l4len, h->now);
        break;
    default:
        log_msg(LOG_INFO, "ip", "unsupported protocol %u from %s", ih->proto, ip4_ntoa(ih->src));
        if (!to_bcast)
            icmp_error(h, pkt, ih->total_len, ICMP_DEST_UNREACH, ICMP_PROTO_UNREACH, 0);
        break;
    }
}

static void forward(host_t *h, const uint8_t *pkt, size_t len, const ip4_hdr_t *ih)
{
    static uint8_t copy[PKT_MAX];
    ip4_t nexthop;
    int rc;

    if (ih->ttl <= 1) {
        h->st.ttl_exceeded++;
        char src[IP4_STRLEN], dst[IP4_STRLEN];
        ip4_format(ih->src, src);
        ip4_format(ih->dst, dst);
        log_msg(LOG_INFO, "ip", "ttl exceeded for %s > %s", src, dst);
        icmp_error(h, pkt, len, ICMP_TIME_EXCEEDED, ICMP_EXC_TTL, 0);
        return;
    }
    if (rt_nexthop(&h->rt, ih->dst, &nexthop, NULL) != RT_OK) {
        h->st.no_route++;
        log_msg(LOG_INFO, "ip", "no route to %s", ip4_ntoa(ih->dst));
        icmp_error(h, pkt, len, ICMP_DEST_UNREACH, ICMP_NET_UNREACH, 0);
        return;
    }
    memcpy(copy, pkt, len);
    ip4_dec_ttl(copy);
    log_msg(LOG_DEBUG, "ip", "forward %s via %s", ip4_ntoa(ih->dst), ip4_ntoa(nexthop));
    if (len > (size_t)h->mtu && (ih->frag & IP4_DF)) {
        log_msg(LOG_INFO, "ip", "datagram of %zu bytes too big for mtu %d", len, h->mtu);
        icmp_error(h, pkt, len, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED, (uint32_t)h->mtu);
        return;
    }
    h->st.ip_fwd++;
    {
        char src[IP4_STRLEN], dst[IP4_STRLEN], nh[IP4_STRLEN];
        ip4_format(ih->src, src);
        ip4_format(ih->dst, dst);
        ip4_format(nexthop, nh);
        log_msg(LOG_INFO, "ip", "forward %s > %s via %s ttl %u", src, dst, nh, copy[8]);
    }
    rc = ip_send_raw(h, copy, len, nexthop);
    if (rc < 0)
        log_msg(LOG_INFO, "ip", "forwarding failed: %s", frag_strerror(rc));
}

static void ipv4_input(host_t *h, const uint8_t *p, size_t len)
{
    static uint8_t whole[PKT_MAX];
    ip4_hdr_t ih;
    int rc = ip4_parse(p, len, &ih, 1);
    int local, bcast;

    h->st.ip_rx++;
    if (rc != IP4_OK) {
        log_msg(LOG_INFO, "drop", "IPv4: %s", ip4_strerror(rc));
        if (rc == IP4_ECKSUM)
            h->st.bad_cksum++;
        h->st.rx_dropped++;
        return;
    }
    bcast = is_local_broadcast(h, ih.dst);
    local = ih.dst == h->ip || bcast;
    if (!local) {
        if (h->forwarding) {
            forward(h, p, ih.total_len, &ih);
        } else {
            log_msg(LOG_INFO, "drop", "IPv4 to %s: not for us", ip4_ntoa(ih.dst));
            h->st.not_for_us++;
        }
        return;
    }
    if (ip4_is_fragment(&ih)) {
        size_t wlen = 0;
        rc = reasm_input(&h->reasm, p, ih.total_len, h->now, whole, sizeof whole, &wlen);
        if (rc == REASM_PENDING) {
            log_msg(LOG_INFO, "frag", "fragment id=%u off=%zu len=%u from %s", ih.id, ip4_frag_offset(&ih),
                    ih.total_len - ih.ihl * 4, ip4_ntoa(ih.src));
            return;
        }
        if (rc != REASM_DONE) {
            log_msg(LOG_INFO, "drop", "fragment id=%u: %s", ih.id, reasm_strerror(rc));
            h->st.rx_dropped++;
            return;
        }
        h->st.ip_reasm++;
        log_msg(LOG_INFO, "frag", "reassembled id=%u, %zu bytes", ih.id, wlen);
        rc = ip4_parse(whole, wlen, &ih, 1);
        if (rc != IP4_OK)
            return;
        deliver(h, whole, wlen, &ih, bcast);
        return;
    }
    deliver(h, p, ih.total_len, &ih, bcast);
}

/* ------------------------------------------------------------------------ */
/* Applications : écho TCP et client                                         */
/* ------------------------------------------------------------------------ */

static void host_tcp_out(void *ctx, ip4_t src, ip4_t dst, const uint8_t *seg, size_t len)
{
    host_t *h = ctx;
    (void)src;
    ip_output(h, dst, IPP_TCP, seg, len, 1);
}

static void quote_data(const uint8_t *d, size_t n, char *out, size_t cap)
{
    size_t i, k = 0;
    for (i = 0; i < n && k + 5 < cap; i++) {
        uint8_t c = d[i];
        if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\')
            out[k++] = (char)c;
        else
            k += (size_t)snprintf(out + k, cap - k, "\\x%02x", c);
    }
    out[k] = '\0';
}

static void client_maybe_close(host_t *h, tcp_conn_t *c)
{
    if (c->sndq.len == 0 && !c->fin_queued && h->client.received >= h->client.dlen)
        tcp_close(&h->tcp, c, h->now);
}

static void host_tcp_event(void *ctx, tcp_conn_t *c, int ev)
{
    static uint8_t buf[1048576];
    host_t *h = ctx;
    int is_client = c == h->client.conn;

    switch (ev) {
    case TCP_EV_ESTABLISHED:
        log_msg(LOG_INFO, "app", "conn %d established", c->id);
        if (is_client && h->client.dlen) {
            tcp_send(&h->tcp, c, h->client.data, h->client.dlen, h->now);
        } else if (is_client) {
            tcp_close(&h->tcp, c, h->now);
        }
        break;
    case TCP_EV_DATA: {
        size_t n = tcp_read(&h->tcp, c, buf, c->rcvlen);
        if (is_client) {
            char q[200];
            quote_data(buf, n < 40 ? n : 40, q, sizeof q);
            h->client.received += n;
            log_msg(LOG_INFO, "app", "conn %d received %zu bytes \"%s\"%s", c->id, n, q, n > 40 ? "..." : "");
            client_maybe_close(h, c);
        } else {
            log_msg(LOG_INFO, "app", "conn %d echo %zu bytes", c->id, n);
            tcp_send(&h->tcp, c, buf, n, h->now);
        }
        break;
    }
    case TCP_EV_ACKED:
        if (is_client)
            client_maybe_close(h, c);
        break;
    case TCP_EV_PEER_FIN:
        log_msg(LOG_INFO, "app", "conn %d peer closed", c->id);
        tcp_close(&h->tcp, c, h->now);
        break;
    case TCP_EV_CLOSED:
    case TCP_EV_RESET:
    case TCP_EV_TIMEOUT:
        log_msg(LOG_INFO, "app", "conn %d %s", c->id,
                ev == TCP_EV_CLOSED ? "closed" : ev == TCP_EV_RESET ? "reset" : "timed out");
        if (is_client)
            h->client.conn = NULL;
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------------ */
/* Temporisations                                                            */
/* ------------------------------------------------------------------------ */

static void reasm_timeout(void *ctx, ip4_t src, ip4_t dst, uint16_t id, const uint8_t *first, size_t len)
{
    host_t *h = ctx;
    (void)dst;
    log_msg(LOG_INFO, "frag", "reassembly timeout id=%u from %s", id, ip4_ntoa(src));
    if (first) {
        static uint8_t orig[IP4_MAX_HLEN + 8];
        memcpy(orig, first, len);
        put_be16(orig + 2, (uint16_t)len);
        icmp_error(h, orig, len, ICMP_TIME_EXCEEDED, ICMP_EXC_FRAGTIME, 0);
    }
}

vtime_t host_next_deadline(const host_t *h)
{
    vtime_t d = tcp_next_deadline(&h->tcp);
    vtime_t r = reasm_next_deadline(&h->reasm);
    int i;
    if (r < d)
        d = r;
    for (i = 0; i < HOST_MAX_ARPREQ; i++)
        if (h->arpreq[i].active && h->arpreq[i].next_try < d)
            d = h->arpreq[i].next_try;
    if (h->ping.enabled && h->ping.sent < h->ping.count && h->ping.next < d)
        d = h->ping.next;
    if (h->client.enabled && !h->client.started && h->client.start < d)
        d = h->client.start;
    return d;
}

static void send_ping(host_t *h)
{
    static uint8_t msg[ICMP_HLEN + 1472];
    uint8_t data[1472];
    int i;
    uint16_t seq = (uint16_t)(h->ping.sent + 1);
    size_t n;

    for (i = 0; i < h->ping.size; i++)
        data[i] = (uint8_t)(0x10 + i);
    n = icmp_build_echo(msg, sizeof msg, 0, h->ping.id, seq, data, (size_t)h->ping.size);
    h->ping.sent_at[h->ping.sent] = h->now;
    h->ping.sent++;
    log_msg(LOG_INFO, "ping", "echo request to %s seq=%u", ip4_ntoa(h->ping.target), seq);
    h->st.icmp_tx++;
    ip_output(h, h->ping.target, IPP_ICMP, msg, n, 0);
}

static void fire_timers(host_t *h)
{
    int i;
    vtime_t now = h->now;

    for (i = 0; i < HOST_MAX_ARPREQ; i++) {
        arpreq_t *rq = &h->arpreq[i];
        if (!rq->active || rq->next_try > now)
            continue;
        if (rq->tries >= h->arp_tries) {
            int n;
            rq->active = 0;
            n = flush_pending(h, rq->ip, 0);
            log_msg(LOG_INFO, "arp", "no reply from %s, dropped %d packet(s)", ip4_ntoa(rq->ip), n);
            continue;
        }
        rq->tries++;
        rq->next_try = now + h->arp_retry;
        send_arp(h, ARP_OP_REQUEST, &MAC_BROADCAST, &MAC_ZERO, rq->ip);
    }
    reasm_expire(&h->reasm, now, reasm_timeout, h);
    tcp_timer(&h->tcp, now);
    if (h->ping.enabled && h->ping.sent < h->ping.count && h->ping.next <= now) {
        send_ping(h);
        h->ping.next += h->ping.interval;
    }
    if (h->client.enabled && !h->client.started && h->client.start <= now) {
        h->client.started = 1;
        log_msg(LOG_INFO, "app", "connecting to %s:%u", ip4_ntoa(h->client.rip), h->client.rport);
        h->client.conn = tcp_connect(&h->tcp, h->ip, h->client.lport, h->client.rip, h->client.rport, now);
    }
}

void host_advance(host_t *h, vtime_t until)
{
    int guard = 0;
    for (;;) {
        vtime_t d = host_next_deadline(h);
        if (d > until)
            break;
        if (d > h->now)
            h->now = d;
        clock_set(h->now);
        fire_timers(h);
        if (++guard > 100000) {
            log_msg(LOG_ERROR, "host", "timer loop detected, giving up");
            break;
        }
    }
    if (until > h->now)
        h->now = until;
    clock_set(h->now);
}

void host_input(host_t *h, const uint8_t *frame, size_t len, vtime_t now)
{
    eth_hdr_t e;

    host_advance(h, now);
    h->st.rx_frames++;
    h->st.rx_bytes += (unsigned)len;
    if (eth_parse(frame, len, &e) != 0) {
        log_msg(LOG_INFO, "drop", "runt frame (%zu bytes)", len);
        h->st.rx_dropped++;
        return;
    }
    if (!mac_eq(&e.dst, &h->mac) && !mac_is_broadcast(&e.dst)) {
        log_msg(LOG_DEBUG, "drop", "frame not for us");
        h->st.not_for_us++;
        return;
    }
    if (e.has_vlan) {
        log_msg(LOG_INFO, "drop", "802.1Q frame (vlan %u)", e.vlan_id);
        h->st.rx_dropped++;
        return;
    }
    switch (e.type) {
    case ETHERTYPE_ARP:
        arp_input(h, frame + e.hlen, len - e.hlen);
        break;
    case ETHERTYPE_IPV4:
        ipv4_input(h, frame + e.hlen, len - e.hlen);
        break;
    default:
        log_msg(LOG_INFO, "drop", "unsupported ethertype 0x%04x", e.type);
        h->st.rx_dropped++;
        break;
    }
}

void host_dump(host_t *h, FILE *f)
{
    const host_stats_t *s = &h->st;
    char ip[IP4_STRLEN], mac[MAC_STRLEN];

    ip4_format(h->ip, ip);
    mac_format(&h->mac, mac);
    fprintf(f, "host %s %s/%d %s mtu %d\n", h->name, ip, h->plen, mac, h->mtu);
    fprintf(f, "frames: rx %u (%u bytes) tx %u (%u bytes) dropped %u not-for-us %u bad-cksum %u\n", s->rx_frames,
            s->rx_bytes, s->tx_frames, s->tx_bytes, s->rx_dropped, s->not_for_us, s->bad_cksum);
    fprintf(f, "arp: rx %u tx %u\n", s->arp_rx, s->arp_tx);
    fprintf(f, "ip: rx %u fwd %u frag-out %u reasm %u no-route %u ttl-exceeded %u\n", s->ip_rx, s->ip_fwd,
            s->ip_frag_out, s->ip_reasm, s->no_route, s->ttl_exceeded);
    fprintf(f, "icmp: rx %u tx %u  udp: rx %u tx %u  dns: %u queries\n", s->icmp_rx, s->icmp_tx, s->udp_rx,
            s->udp_tx, s->dns_queries);
    fprintf(f, "tcp: in %u out %u retrans %u rst %u bad-cksum %u dropped %u\n", h->tcp.segs_in, h->tcp.segs_out,
            h->tcp.retrans, h->tcp.rst_out, h->tcp.bad_cksum, h->tcp.dropped);
    fprintf(f, "reasm: completed %u timeouts %u evicted %u overlaps %u errors %u pending %d\n", h->reasm.completed,
            h->reasm.timeouts, h->reasm.evicted, h->reasm.overlaps, h->reasm.errors, reasm_pending(&h->reasm));
    if (h->ping.enabled)
        fprintf(f, "ping: %d sent, %d received\n", h->ping.sent, h->ping.received);
    fprintf(f, "arp cache:\n");
    arp_cache_dump(f, h->now);
    fprintf(f, "routes:\n");
    {
        int i;
        rt_sort(&h->rt);
        for (i = 0; i < h->rt.n; i++) {
            char line[128];
            rt_format(&h->rt.r[i], line, sizeof line);
            fprintf(f, "  %s\n", line);
        }
    }
    fprintf(f, "tcp connections: %d\n", tcp_conn_count(&h->tcp));
    tcp_dump(&h->tcp, f);
}
