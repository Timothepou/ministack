#include "pktscript.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addr.h"
#include "arp.h"
#include "buf.h"
#include "cksum.h"
#include "dns.h"
#include "eth.h"
#include "icmp.h"
#include "ipv4.h"
#include "tcp.h"
#include "udp.h"
#include "util.h"

#define MAX_TOKENS 32
#define MAX_FRAME 65600

typedef struct {
    char *key;
    char *val; /* NULL pour un drapeau sans valeur */
    int col;
    int used;
} token_t;

typedef struct {
    const char *fname;
    int line;
    char *err;
    size_t errcap;
    /* état persistant */
    uint64_t now;
    uint64_t step;
    mac_t eth_src;
    mac_t eth_dst;
    uint8_t ttl;
    uint16_t next_id;
    int count;
    pkt_emit_fn emit;
    void *ctx;
    /* ligne courante */
    token_t tok[MAX_TOKENS];
    int ntok;
    int cmd_col;
    const char *idkey; /* clé de l'identifiant IP ("id", ou "ipid" pour ICMP) */
} script_t;

static int fail(script_t *s, int col, const char *fmt, ...)
{
    va_list ap;
    int n = snprintf(s->err, s->errcap, "%s:%d:%d: ", s->fname, s->line, col);
    if (n >= 0 && (size_t)n < s->errcap) {
        va_start(ap, fmt);
        vsnprintf(s->err + n, s->errcap - (size_t)n, fmt, ap);
        va_end(ap);
    }
    return -1;
}

/* ---- découpage d'une ligne ---- */

static int tokenize(script_t *s, char *line, char **words, int *cols, int max)
{
    char *p = line;
    int n = 0;

    for (;;) {
        char *w;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p || *p == '#')
            break;
        if (n >= max)
            return fail(s, (int)(p - line) + 1, "too many fields");
        w = p;
        cols[n] = (int)(p - line) + 1;
        while (*p && *p != ' ' && *p != '\t') {
            if (*p == '"') {
                p++;
                while (*p && *p != '"') {
                    if (*p == '\\' && p[1])
                        p++;
                    p++;
                }
                if (*p != '"')
                    return fail(s, cols[n], "unterminated string");
            }
            p++;
        }
        if (*p)
            *p++ = '\0';
        words[n++] = w;
    }
    return n;
}

static token_t *find_tok(script_t *s, const char *key)
{
    int i;
    for (i = 0; i < s->ntok; i++) {
        if (!s->tok[i].used && strcmp(s->tok[i].key, key) == 0) {
            s->tok[i].used = 1;
            return &s->tok[i];
        }
    }
    return NULL;
}

static int has_flag(script_t *s, const char *key)
{
    token_t *t = find_tok(s, key);
    if (!t)
        return 0;
    if (t->val)
        return fail(s, t->col, "'%s' takes no value", key);
    return 1;
}

static int need_val(script_t *s, token_t *t)
{
    if (!t->val || !*t->val)
        return fail(s, t->col, "missing value for '%s'", t->key);
    return 0;
}

static int get_u32(script_t *s, const char *key, uint32_t *out, uint32_t max, int required)
{
    token_t *t = find_tok(s, key);
    if (!t) {
        if (required)
            return fail(s, s->cmd_col, "missing '%s'", key);
        return 1;
    }
    if (need_val(s, t))
        return -1;
    if (parse_u32(t->val, out) != 0 || *out > max)
        return fail(s, t->col, "bad value for '%s': %s", key, t->val);
    return 0;
}

static int get_ip(script_t *s, const char *key, ip4_t *out, int required)
{
    token_t *t = find_tok(s, key);
    if (!t) {
        if (required)
            return fail(s, s->cmd_col, "missing '%s'", key);
        return 1;
    }
    if (need_val(s, t))
        return -1;
    if (ip4_aton(t->val, out) != 0)
        return fail(s, t->col, "bad IPv4 address '%s'", t->val);
    return 0;
}

static int get_mac(script_t *s, const char *key, mac_t *out)
{
    token_t *t = find_tok(s, key);
    if (!t)
        return 1;
    if (need_val(s, t))
        return -1;
    if (mac_parse(t->val, out) != 0)
        return fail(s, t->col, "bad MAC address '%s'", t->val);
    return 0;
}

static int get_endpoint(script_t *s, const char *key, ip4_t *ip, uint16_t *port)
{
    token_t *t = find_tok(s, key);
    char buf[64];
    char *colon;
    uint32_t p;

    if (!t)
        return fail(s, s->cmd_col, "missing '%s'", key);
    if (need_val(s, t))
        return -1;
    if (strlen(t->val) >= sizeof buf)
        return fail(s, t->col, "bad endpoint '%s'", t->val);
    strcpy(buf, t->val);
    colon = strchr(buf, ':');
    if (!colon)
        return fail(s, t->col, "expected IP:PORT for '%s'", key);
    *colon = '\0';
    if (ip4_aton(buf, ip) != 0)
        return fail(s, t->col, "bad IPv4 address '%s'", buf);
    if (parse_u32(colon + 1, &p) != 0 || p > 65535)
        return fail(s, t->col, "bad port '%s'", colon + 1);
    *port = (uint16_t)p;
    return 0;
}

long pktscript_data(const char *v, uint8_t *out, size_t cap)
{
    size_t n = 0;

    if (v[0] == '"') {
        const char *p = v + 1;
        while (*p && *p != '"') {
            uint8_t c = (uint8_t)*p++;
            if (c == '\\') {
                char e = *p++;
                switch (e) {
                case 'n':
                    c = '\n';
                    break;
                case 'r':
                    c = '\r';
                    break;
                case 't':
                    c = '\t';
                    break;
                case '0':
                    c = 0;
                    break;
                case '\\':
                case '"':
                    c = (uint8_t)e;
                    break;
                case 'x': {
                    int i, val = 0;
                    for (i = 0; i < 2; i++) {
                        char h = *p++;
                        if (!isxdigit((unsigned char)h))
                            return -1;
                        val = val * 16 + (isdigit((unsigned char)h) ? h - '0' : (tolower((unsigned char)h) - 'a' + 10));
                    }
                    c = (uint8_t)val;
                    break;
                }
                default:
                    return -1;
                }
            }
            if (n >= cap)
                return -1;
            out[n++] = c;
        }
        if (*p != '"' || p[1])
            return -1;
        return (long)n;
    }
    if (str_startswith(v, "hex:")) {
        const char *p = v + 4;
        while (*p) {
            int hi, lo;
            if (*p == '.' || *p == '_') {
                p++;
                continue;
            }
            if (!isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]))
                return -1;
            hi = isdigit((unsigned char)p[0]) ? p[0] - '0' : tolower((unsigned char)p[0]) - 'a' + 10;
            lo = isdigit((unsigned char)p[1]) ? p[1] - '0' : tolower((unsigned char)p[1]) - 'a' + 10;
            if (n >= cap)
                return -1;
            out[n++] = (uint8_t)(hi * 16 + lo);
            p += 2;
        }
        return (long)n;
    }
    if (str_startswith(v, "fill:") || str_startswith(v, "zero:")) {
        uint32_t count, i;
        int zero = v[0] == 'z';
        if (parse_u32(v + 5, &count) != 0 || count > cap)
            return -1;
        for (i = 0; i < count; i++)
            out[i] = zero ? 0 : (uint8_t)('a' + i % 26);
        return (long)count;
    }
    return -1;
}

static long get_data(script_t *s, uint8_t *out, size_t cap)
{
    token_t *t = find_tok(s, "data");
    long n;
    if (!t)
        return 0;
    if (need_val(s, t))
        return -1;
    n = pktscript_data(t->val, out, cap);
    if (n < 0)
        return fail(s, t->col, "bad data value");
    return n;
}

/* ---- construction des trames ---- */

typedef struct {
    uint8_t buf[MAX_FRAME];
    size_t len;
} frame_t;

/* Ajoute l'en-tête Ethernet (et 802.1Q) devant payload ; applique les surcharges eth.*. */
static int build_eth(script_t *s, frame_t *f, uint16_t type, const mac_t *def_dst, const uint8_t *payload,
                     size_t plen)
{
    mac_t src = s->eth_src, dst = def_dst ? *def_dst : s->eth_dst;
    uint32_t vlan = 0, etype = type;
    int has_vlan, rc;
    size_t off = 0;

    if (get_mac(s, "eth.src", &src) < 0 || get_mac(s, "eth.dst", &dst) < 0)
        return -1;
    rc = get_u32(s, "vlan", &vlan, 4095, 0);
    if (rc < 0)
        return -1;
    has_vlan = rc == 0;
    if (get_u32(s, "eth.type", &etype, 0xffff, 0) < 0)
        return -1;
    if (plen + ETH_VLAN_HLEN > sizeof f->buf)
        return fail(s, s->cmd_col, "frame too large");
    memcpy(f->buf, dst.b, 6);
    memcpy(f->buf + 6, src.b, 6);
    off = 12;
    if (has_vlan) {
        put_be16(f->buf + off, ETHERTYPE_VLAN);
        put_be16(f->buf + off + 2, (uint16_t)vlan);
        off += 4;
    }
    put_be16(f->buf + off, (uint16_t)etype);
    off += 2;
    memcpy(f->buf + off, payload, plen);
    f->len = off + plen;
    rc = has_flag(s, "nopad");
    if (rc < 0)
        return -1;
    if (!rc)
        f->len = eth_pad(f->buf, f->len, sizeof f->buf);
    return 0;
}

/* Construit un datagramme IPv4 autour de l4 et l'encapsule. */
static int build_ip(script_t *s, frame_t *f, ip4_t src, ip4_t dst, uint8_t proto, const uint8_t *l4, size_t l4len)
{
    static uint8_t pkt[MAX_FRAME];
    ip4_hdr_t h;
    uint32_t v;
    size_t hlen;
    int rc;
    token_t *t;

    if (l4len + IP4_MAX_HLEN > IP4_MAX_LEN)
        return fail(s, s->cmd_col, "datagram too large");
    ip4_hdr_init(&h, src, dst, proto, s->ttl, l4len);
    h.id = s->next_id;
    if ((rc = get_u32(s, s->idkey, &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        h.id = (uint16_t)v;
    else
        s->next_id++;
    if ((rc = get_u32(s, "ttl", &v, 255, 0)) < 0)
        return -1;
    if (rc == 0)
        h.ttl = (uint8_t)v;
    if ((rc = get_u32(s, "tos", &v, 255, 0)) < 0)
        return -1;
    if (rc == 0)
        h.tos = (uint8_t)v;
    if ((rc = has_flag(s, "df")) < 0)
        return -1;
    if (rc)
        h.frag |= IP4_DF;
    if ((rc = has_flag(s, "mf")) < 0)
        return -1;
    if (rc)
        h.frag |= IP4_MF;
    t = find_tok(s, "off");
    if (t) {
        if (need_val(s, t))
            return -1;
        if (parse_u32(t->val, &v) != 0 || v > 65528)
            return fail(s, t->col, "bad value for 'off': %s", t->val);
        if (v % 8)
            return fail(s, t->col, "fragment offset must be a multiple of 8");
        h.frag |= (uint16_t)(v / 8);
    }
    t = find_tok(s, "ipopts");
    if (t) {
        long n;
        if (need_val(s, t))
            return -1;
        n = pktscript_data(t->val, h.opts, sizeof h.opts);
        if (n < 0)
            return fail(s, t->col, "bad IP options");
        h.opt_len = (size_t)n;
        h.total_len = (uint16_t)(ip4_hlen(&h) + l4len);
    }
    if ((rc = get_u32(s, "iplen", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        h.total_len = (uint16_t)v;
    hlen = ip4_build_hdr(pkt, sizeof pkt, &h);
    if (!hlen)
        return fail(s, s->cmd_col, "cannot build IP header");
    if ((rc = get_u32(s, "ipcksum", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        put_be16(pkt + 10, (uint16_t)v);
    memcpy(pkt + hlen, l4, l4len);
    return build_eth(s, f, ETHERTYPE_IPV4, NULL, pkt, hlen + l4len);
}

static int force_l4_cksum(script_t *s, uint8_t *l4, size_t off)
{
    uint32_t v;
    int rc = get_u32(s, "cksum", &v, 0xffff, 0);
    if (rc < 0)
        return -1;
    if (rc == 0)
        put_be16(l4 + off, (uint16_t)v);
    return 0;
}

static int cmd_arp(script_t *s, const char *sub, int sub_col, frame_t *f)
{
    arp_pkt_t a;
    uint8_t buf[ARP_LEN];
    mac_t sha = s->eth_src, tha = MAC_ZERO;
    ip4_t spa = 0, tpa = 0;
    uint16_t op;
    uint32_t opv;
    int rc;

    if (strcmp(sub, "request") == 0)
        op = ARP_OP_REQUEST;
    else if (strcmp(sub, "reply") == 0)
        op = ARP_OP_REPLY;
    else
        return fail(s, sub_col, "unknown arp operation '%s'", sub);
    if (get_mac(s, "sha", &sha) < 0 || get_mac(s, "tha", &tha) < 0)
        return -1;
    if (get_ip(s, "spa", &spa, 1) != 0 || get_ip(s, "tpa", &tpa, 1) != 0)
        return -1;
    if ((rc = get_u32(s, "op", &opv, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        op = (uint16_t)opv;
    arp_make(&a, op, &sha, spa, &tha, tpa);
    arp_build(buf, sizeof buf, &a);
    if (op == ARP_OP_REQUEST)
        return build_eth(s, f, ETHERTYPE_ARP, &MAC_BROADCAST, buf, sizeof buf);
    return build_eth(s, f, ETHERTYPE_ARP, NULL, buf, sizeof buf);
}

static int cmd_icmp(script_t *s, const char *sub, int sub_col, frame_t *f)
{
    static uint8_t data[MAX_FRAME], l4[MAX_FRAME];
    ip4_t src, dst;
    uint32_t id = 0, seq = 0, code = 0, type, rest = 0;
    long dlen;
    size_t n;

    if (strcmp(sub, "echo") == 0)
        type = ICMP_ECHO_REQUEST;
    else if (strcmp(sub, "reply") == 0)
        type = ICMP_ECHO_REPLY;
    else if (strcmp(sub, "unreach") == 0)
        type = ICMP_DEST_UNREACH;
    else if (strcmp(sub, "timex") == 0)
        type = ICMP_TIME_EXCEEDED;
    else if (strcmp(sub, "type") == 0)
        type = 0xffffffff;
    else
        return fail(s, sub_col, "unknown icmp message '%s'", sub);
    if (get_ip(s, "src", &src, 1) != 0 || get_ip(s, "dst", &dst, 1) != 0)
        return -1;
    if (type == 0xffffffff && get_u32(s, "t", &type, 255, 1) != 0)
        return -1;
    if (get_u32(s, "code", &code, 255, 0) < 0)
        return -1;
    if (type == ICMP_ECHO_REQUEST || type == ICMP_ECHO_REPLY) {
        if (get_u32(s, "id", &id, 0xffff, 0) < 0 || get_u32(s, "seq", &seq, 0xffff, 0) < 0)
            return -1;
        rest = (id << 16) | seq;
    } else if (get_u32(s, "rest", &rest, 0xffffffff, 0) < 0) {
        return -1;
    }
    dlen = get_data(s, data, sizeof data - 64);
    if (dlen < 0)
        return -1;
    n = icmp_build(l4, sizeof l4, (uint8_t)type, (uint8_t)code, rest, data, (size_t)dlen);
    if (force_l4_cksum(s, l4, 2) < 0)
        return -1;
    /* "id" désigne ici l'identifiant d'écho : l'identifiant IP passe par "ipid" */
    s->idkey = "ipid";
    return build_ip(s, f, src, dst, IPP_ICMP, l4, n);
}

static int cmd_udp(script_t *s, frame_t *f)
{
    static uint8_t data[MAX_FRAME], l4[MAX_FRAME];
    ip4_t src, dst;
    uint16_t sport, dport;
    long dlen;
    size_t n;
    int nock;

    if (get_endpoint(s, "src", &src, &sport) || get_endpoint(s, "dst", &dst, &dport))
        return -1;
    dlen = get_data(s, data, sizeof data - 128);
    if (dlen < 0)
        return -1;
    nock = has_flag(s, "nocksum");
    if (nock < 0)
        return -1;
    n = udp_build(l4, sizeof l4, src, dst, sport, dport, data, (size_t)dlen, !nock);
    if (!n)
        return fail(s, s->cmd_col, "UDP datagram too large");
    if (force_l4_cksum(s, l4, 6) < 0)
        return -1;
    return build_ip(s, f, src, dst, IPP_UDP, l4, n);
}

static int parse_tcp_flags(const char *v, uint8_t *out)
{
    uint8_t fl = 0;
    if (strcmp(v, "none") == 0) {
        *out = 0;
        return 0;
    }
    for (; *v; v++) {
        switch (*v) {
        case 'F':
            fl |= TH_FIN;
            break;
        case 'S':
            fl |= TH_SYN;
            break;
        case 'R':
            fl |= TH_RST;
            break;
        case 'P':
            fl |= TH_PSH;
            break;
        case 'A':
        case '.':
            fl |= TH_ACK;
            break;
        case 'U':
            fl |= TH_URG;
            break;
        case 'E':
            fl |= TH_ECE;
            break;
        case 'W':
            fl |= TH_CWR;
            break;
        default:
            return -1;
        }
    }
    *out = fl;
    return 0;
}

static int cmd_tcp(script_t *s, frame_t *f)
{
    static uint8_t data[MAX_FRAME], l4[MAX_FRAME];
    tcp_seg_t seg;
    ip4_t src, dst;
    uint32_t v;
    long dlen;
    size_t n;
    int rc;
    token_t *t;

    tcp_seg_init(&seg);
    seg.win = 65535;
    if (get_endpoint(s, "src", &src, &seg.sport) || get_endpoint(s, "dst", &dst, &seg.dport))
        return -1;
    t = find_tok(s, "flags");
    if (t) {
        if (need_val(s, t))
            return -1;
        if (parse_tcp_flags(t->val, &seg.flags) != 0)
            return fail(s, t->col, "bad TCP flags '%s'", t->val);
    } else {
        seg.flags = TH_ACK;
    }
    if (get_u32(s, "seq", &seg.seq, 0xffffffff, 0) < 0 || get_u32(s, "ack", &seg.ack, 0xffffffff, 0) < 0)
        return -1;
    if ((rc = get_u32(s, "win", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        seg.win = (uint16_t)v;
    if ((rc = get_u32(s, "urg", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        seg.urg = (uint16_t)v;
    if ((rc = get_u32(s, "mss", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0) {
        seg.has_mss = 1;
        seg.mss = (uint16_t)v;
    }
    if ((rc = get_u32(s, "ws", &v, 255, 0)) < 0)
        return -1;
    if (rc == 0) {
        seg.has_ws = 1;
        seg.ws = (uint8_t)v;
    }
    if ((rc = has_flag(s, "sackok")) < 0)
        return -1;
    seg.sack_ok = rc;
    t = find_tok(s, "ts");
    if (t) {
        char buf[48];
        char *comma;
        if (need_val(s, t))
            return -1;
        if (strlen(t->val) >= sizeof buf)
            return fail(s, t->col, "bad timestamp '%s'", t->val);
        strcpy(buf, t->val);
        comma = strchr(buf, ',');
        if (!comma)
            return fail(s, t->col, "expected ts=VAL,ECR");
        *comma = '\0';
        if (parse_u32(buf, &seg.tsval) != 0 || parse_u32(comma + 1, &seg.tsecr) != 0)
            return fail(s, t->col, "bad timestamp '%s'", t->val);
        seg.has_ts = 1;
    }
    dlen = get_data(s, data, sizeof data - 128);
    if (dlen < 0)
        return -1;
    n = tcp_build(l4, sizeof l4, src, dst, &seg, data, (size_t)dlen);
    if (!n)
        return fail(s, s->cmd_col, "TCP segment too large");
    if (force_l4_cksum(s, l4, 16) < 0)
        return -1;
    return build_ip(s, f, src, dst, IPP_TCP, l4, n);
}

static int cmd_dns(script_t *s, const char *sub, int sub_col, frame_t *f)
{
    static uint8_t msg[1024], l4[2048];
    ip4_t src, dst;
    uint16_t sport, dport;
    uint32_t id = 0;
    uint16_t qtype = DNS_T_A;
    token_t *t;
    size_t n;
    int rd;

    if (strcmp(sub, "query") != 0)
        return fail(s, sub_col, "unknown dns message '%s'", sub);
    if (get_endpoint(s, "src", &src, &sport) || get_endpoint(s, "dst", &dst, &dport))
        return -1;
    if (get_u32(s, "qid", &id, 0xffff, 0) < 0)
        return -1;
    t = find_tok(s, "type");
    if (t) {
        uint32_t num;
        if (need_val(s, t))
            return -1;
        qtype = dns_type_parse(t->val);
        if (!qtype) {
            if (parse_u32(t->val, &num) != 0 || num > 0xffff)
                return fail(s, t->col, "unknown query type '%s'", t->val);
            qtype = (uint16_t)num;
        }
    }
    rd = has_flag(s, "rd");
    if (rd < 0)
        return -1;
    t = find_tok(s, "name");
    if (!t)
        return fail(s, s->cmd_col, "missing 'name'");
    if (need_val(s, t))
        return -1;
    n = dns_build_query(msg, sizeof msg, (uint16_t)id, t->val, qtype, rd);
    if (!n)
        return fail(s, t->col, "bad domain name '%s'", t->val);
    n = udp_build(l4, sizeof l4, src, dst, sport, dport, msg, n, 1);
    return build_ip(s, f, src, dst, IPP_UDP, l4, n);
}

static int cmd_ip(script_t *s, frame_t *f)
{
    static uint8_t data[MAX_FRAME];
    ip4_t src, dst;
    uint32_t proto;
    long dlen;

    if (get_ip(s, "src", &src, 1) != 0 || get_ip(s, "dst", &dst, 1) != 0)
        return -1;
    if (get_u32(s, "proto", &proto, 255, 1) != 0)
        return -1;
    dlen = get_data(s, data, sizeof data - 128);
    if (dlen < 0)
        return -1;
    return build_ip(s, f, src, dst, (uint8_t)proto, data, (size_t)dlen);
}

static int cmd_raw(script_t *s, frame_t *f)
{
    token_t *t = find_tok(s, "data");
    long n;
    if (!t)
        return fail(s, s->cmd_col, "missing 'data'");
    if (need_val(s, t))
        return -1;
    n = pktscript_data(t->val, f->buf, sizeof f->buf);
    if (n < 0)
        return fail(s, t->col, "bad data value");
    f->len = (size_t)n;
    return 0;
}

static int cmd_set(script_t *s)
{
    uint32_t v;
    int rc;
    if (get_mac(s, "eth.src", &s->eth_src) < 0 || get_mac(s, "eth.dst", &s->eth_dst) < 0)
        return -1;
    if ((rc = get_u32(s, "ttl", &v, 255, 0)) < 0)
        return -1;
    if (rc == 0)
        s->ttl = (uint8_t)v;
    if ((rc = get_u32(s, "id", &v, 0xffff, 0)) < 0)
        return -1;
    if (rc == 0)
        s->next_id = (uint16_t)v;
    return 0;
}

static int time_arg(script_t *s, char **words, int *cols, int nw, uint64_t *out)
{
    if (nw != 2)
        return fail(s, cols[0], "'%s' expects one time value", words[0]);
    if (parse_time(words[1], out) != 0)
        return fail(s, cols[1], "bad time '%s'", words[1]);
    return 0;
}

static int run_line(script_t *s, char *line)
{
    static frame_t frame;
    char *words[MAX_TOKENS + 2];
    int cols[MAX_TOKENS + 2];
    int nw, first_kv = 1, i, rc;
    const char *cmd;
    uint32_t snap = 0;
    int has_snap;

    nw = tokenize(s, line, words, cols, MAX_TOKENS + 2);
    if (nw <= 0)
        return nw;
    cmd = words[0];
    s->cmd_col = cols[0];

    if (strcmp(cmd, "at") == 0)
        return time_arg(s, words, cols, nw, &s->now);
    if (strcmp(cmd, "wait") == 0) {
        uint64_t d;
        if (time_arg(s, words, cols, nw, &d) != 0)
            return -1;
        s->now += d;
        return 0;
    }
    if (strcmp(cmd, "step") == 0)
        return time_arg(s, words, cols, nw, &s->step);

    if (strcmp(cmd, "arp") == 0 || strcmp(cmd, "icmp") == 0 || strcmp(cmd, "dns") == 0) {
        if (nw < 2 || strchr(words[1], '='))
            return fail(s, cols[0], "'%s' expects an operation", cmd);
        first_kv = 2;
    }
    s->ntok = 0;
    for (i = first_kv; i < nw; i++) {
        token_t *t = &s->tok[s->ntok++];
        char *eq = strchr(words[i], '=');
        t->key = words[i];
        t->val = NULL;
        t->col = cols[i];
        t->used = 0;
        if (eq) {
            *eq = '\0';
            t->val = eq + 1;
        }
    }

    frame.len = 0;
    s->idkey = "id";
    if (strcmp(cmd, "set") == 0)
        rc = cmd_set(s);
    else if (strcmp(cmd, "arp") == 0)
        rc = cmd_arp(s, words[1], cols[1], &frame);
    else if (strcmp(cmd, "icmp") == 0)
        rc = cmd_icmp(s, words[1], cols[1], &frame);
    else if (strcmp(cmd, "udp") == 0)
        rc = cmd_udp(s, &frame);
    else if (strcmp(cmd, "tcp") == 0)
        rc = cmd_tcp(s, &frame);
    else if (strcmp(cmd, "dns") == 0)
        rc = cmd_dns(s, words[1], cols[1], &frame);
    else if (strcmp(cmd, "ip") == 0)
        rc = cmd_ip(s, &frame);
    else if (strcmp(cmd, "raw") == 0)
        rc = cmd_raw(s, &frame);
    else
        return fail(s, cols[0], "unknown command '%s'", cmd);
    if (rc < 0)
        return -1;
    if (strcmp(cmd, "set") == 0) {
        for (i = 0; i < s->ntok; i++)
            if (!s->tok[i].used)
                return fail(s, s->tok[i].col, "unknown key '%s'", s->tok[i].key);
        return 0;
    }
    has_snap = get_u32(s, "snap", &snap, 0xffffffff, 0);
    if (has_snap < 0)
        return -1;
    for (i = 0; i < s->ntok; i++)
        if (!s->tok[i].used)
            return fail(s, s->tok[i].col, "unknown key '%s'", s->tok[i].key);
    if (s->emit(s->ctx, s->now, frame.buf, frame.len, has_snap == 0 && snap < frame.len ? snap : frame.len) != 0)
        return fail(s, cols[0], "output error");
    s->count++;
    s->now += s->step;
    return 0;
}

int pktscript_run(const char *text, const char *fname, pkt_emit_fn emit, void *ctx, char *err, size_t errcap)
{
    script_t *s = xcalloc(1, sizeof *s);
    const char *p = text;
    int count;

    s->fname = fname;
    s->err = err;
    s->errcap = errcap;
    s->step = 1000;
    s->ttl = 64;
    s->next_id = 1;
    s->emit = emit;
    s->ctx = ctx;
    mac_parse("02:00:00:00:00:02", &s->eth_src);
    mac_parse("02:00:00:00:00:01", &s->eth_dst);

    while (*p) {
        char line[4096];
        const char *eol = strchr(p, '\n');
        size_t n = eol ? (size_t)(eol - p) : strlen(p);
        s->line++;
        if (n >= sizeof line) {
            fail(s, 1, "line too long");
            free(s);
            return -1;
        }
        memcpy(line, p, n);
        line[n] = '\0';
        if (n && line[n - 1] == '\r')
            line[n - 1] = '\0';
        p += n + (eol ? 1 : 0);
        if (run_line(s, line) < 0) {
            free(s);
            return -1;
        }
    }
    count = s->count;
    free(s);
    return count;
}
