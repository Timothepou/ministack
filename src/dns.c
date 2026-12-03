#include "dns.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

static int put_char(char *out, size_t cap, size_t *n, char c)
{
    if (*n + 1 >= cap)
        return -1;
    out[(*n)++] = c;
    out[*n] = '\0';
    return 0;
}

int dns_read_name(const uint8_t *msg, size_t len, size_t *pos, char *out, size_t cap)
{
    size_t p = *pos, n = 0;
    int jumped = 0;
    int8_t hops = 0;

    if (cap < 2)
        return DNS_ENAME;
    out[0] = '\0';
    for (;;) {
        uint8_t c;
        if (p >= len)
            return DNS_ESHORT;
        c = msg[p];
        if ((c & 0xc0) == 0xc0) {
            size_t target;
            if (p + 1 >= len)
                return DNS_ESHORT;
            target = ((size_t)(c & 0x3f) << 8) | msg[p + 1];
            if (!jumped)
                *pos = p + 2;
            jumped = 1;
            hops++;
            if (hops < 0)
                return DNS_ELOOP;
            p = target;
            continue;
        }
        if (c & 0xc0)
            return DNS_ENAME;
        p++;
        if (c == 0)
            break;
        if (p + c > len)
            return DNS_ESHORT;
        while (c--) {
            uint8_t ch = msg[p++];
            if (ch == '.' || ch == '\\') {
                if (put_char(out, cap, &n, '\\') || put_char(out, cap, &n, (char)ch))
                    return DNS_ENAME;
            } else if (ch < 0x21 || ch > 0x7e) {
                char esc[5];
                size_t i;
                snprintf(esc, sizeof esc, "\\%03u", ch);
                for (i = 0; esc[i]; i++)
                    if (put_char(out, cap, &n, esc[i]))
                        return DNS_ENAME;
            } else if (put_char(out, cap, &n, (char)ch)) {
                return DNS_ENAME;
            }
        }
        if (put_char(out, cap, &n, '.'))
            return DNS_ENAME;
    }
    if (n == 0 && put_char(out, cap, &n, '.'))
        return DNS_ENAME;
    if (!jumped)
        *pos = p;
    return DNS_OK;
}

int dns_write_name(wbuf_t *b, const char *name)
{
    const char *s = name;
    size_t total = 0;

    if (strcmp(name, ".") == 0 || !*name) {
        wb_u8(b, 0);
        return b->err ? -1 : 0;
    }
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        if (l == 0 || l > 63)
            return -1;
        total += l + 1;
        if (total > 254)
            return -1;
        wb_u8(b, (uint8_t)l);
        wb_bytes(b, s, l);
        s += l;
        if (*s == '.')
            s++;
    }
    wb_u8(b, 0);
    return b->err ? -1 : 0;
}

static int format_rdata(const uint8_t *msg, size_t len, size_t pos, dns_rr_t *rr)
{
    size_t end = pos + rr->rdlen;
    char name[DNS_MAX_NAME];
    int rc;

    rr->rdata[0] = '\0';
    switch (rr->type) {
    case DNS_T_A:
        if (rr->rdlen != 4)
            return DNS_ERDATA;
        ip4_format(get_be32(msg + pos), rr->rdata);
        return DNS_OK;
    case DNS_T_AAAA: {
        size_t i, n = 0;
        if (rr->rdlen != 16)
            return DNS_ERDATA;
        for (i = 0; i < 16; i += 2)
            n += (size_t)snprintf(rr->rdata + n, sizeof rr->rdata - n, "%s%x", i ? ":" : "",
                                  get_be16(msg + pos + i));
        return DNS_OK;
    }
    case DNS_T_NS:
    case DNS_T_CNAME:
    case DNS_T_PTR:
        rc = dns_read_name(msg, len, &pos, rr->rdata, sizeof rr->rdata);
        if (rc != DNS_OK)
            return rc;
        return pos == end ? DNS_OK : DNS_ERDATA;
    case DNS_T_MX: {
        uint16_t pref;
        if (rr->rdlen < 3)
            return DNS_ERDATA;
        pref = get_be16(msg + pos);
        pos += 2;
        rc = dns_read_name(msg, len, &pos, name, sizeof name);
        if (rc != DNS_OK)
            return rc;
        snprintf(rr->rdata, sizeof rr->rdata, "%u %s", pref, name);
        return pos == end ? DNS_OK : DNS_ERDATA;
    }
    case DNS_T_TXT: {
        size_t n = 0;
        while (pos < end) {
            uint8_t l = msg[pos++];
            size_t i;
            if (pos + l > end)
                return DNS_ERDATA;
            if (n && put_char(rr->rdata, sizeof rr->rdata, &n, ' '))
                return DNS_ERDATA;
            if (put_char(rr->rdata, sizeof rr->rdata, &n, '"'))
                return DNS_ERDATA;
            for (i = 0; i < l; i++) {
                char ch = (char)msg[pos + i];
                if (!isprint((unsigned char)ch))
                    ch = '?';
                if (put_char(rr->rdata, sizeof rr->rdata, &n, ch))
                    return DNS_ERDATA;
            }
            if (put_char(rr->rdata, sizeof rr->rdata, &n, '"'))
                return DNS_ERDATA;
            pos += l;
        }
        return DNS_OK;
    }
    case DNS_T_SOA: {
        char rname[DNS_MAX_NAME];
        rc = dns_read_name(msg, len, &pos, name, sizeof name);
        if (rc == DNS_OK)
            rc = dns_read_name(msg, len, &pos, rname, sizeof rname);
        if (rc != DNS_OK)
            return rc;
        if (pos + 20 != end)
            return DNS_ERDATA;
        snprintf(rr->rdata, sizeof rr->rdata, "%.120s %.120s %u", name, rname, get_be32(msg + pos));
        return DNS_OK;
    }
    default:
        snprintf(rr->rdata, sizeof rr->rdata, "len=%u", rr->rdlen);
        return DNS_OK;
    }
}

int dns_parse(const uint8_t *p, size_t len, dns_msg_t *m)
{
    size_t pos = DNS_HLEN;
    int i, rc, total;

    memset(m, 0, sizeof *m);
    if (len < DNS_HLEN)
        return DNS_ESHORT;
    m->id = get_be16(p);
    m->flags = get_be16(p + 2);
    m->qdcount = get_be16(p + 4);
    m->ancount = get_be16(p + 6);
    m->nscount = get_be16(p + 8);
    m->arcount = get_be16(p + 10);
    if (m->qdcount > DNS_MAX_Q)
        return DNS_ETOOMANY;
    for (i = 0; i < m->qdcount; i++) {
        dns_q_t *q = &m->q[i];
        rc = dns_read_name(p, len, &pos, q->name, sizeof q->name);
        if (rc != DNS_OK)
            return rc;
        if (pos + 4 > len)
            return DNS_ESHORT;
        q->type = get_be16(p + pos);
        q->cls = get_be16(p + pos + 2);
        pos += 4;
        m->nq++;
    }
    total = m->ancount + m->nscount + m->arcount;
    if (total > DNS_MAX_RR)
        return DNS_ETOOMANY;
    for (i = 0; i < total; i++) {
        dns_rr_t *rr = &m->rr[i];
        rc = dns_read_name(p, len, &pos, rr->name, sizeof rr->name);
        if (rc != DNS_OK)
            return rc;
        if (pos + 10 > len)
            return DNS_ESHORT;
        rr->type = get_be16(p + pos);
        rr->cls = get_be16(p + pos + 2);
        rr->ttl = get_be32(p + pos + 4);
        rr->rdlen = get_be16(p + pos + 8);
        pos += 10;
        if (pos + rr->rdlen > len)
            return DNS_ESHORT;
        rr->section = i < m->ancount ? 1 : i < m->ancount + m->nscount ? 2 : 3;
        rc = format_rdata(p, len, pos, rr);
        if (rc != DNS_OK)
            return rc;
        pos += rr->rdlen;
        m->nrr++;
    }
    return DNS_OK;
}

const char *dns_strerror(int err)
{
    switch (err) {
    case DNS_OK:
        return "ok";
    case DNS_ESHORT:
        return "truncated message";
    case DNS_ENAME:
        return "bad name";
    case DNS_ELOOP:
        return "compression loop";
    case DNS_ETOOMANY:
        return "too many records";
    case DNS_ERDATA:
        return "bad rdata";
    default:
        return "unknown error";
    }
}

static const struct {
    uint16_t type;
    const char *name;
} type_names[] = {
    {DNS_T_A, "A"},     {DNS_T_NS, "NS"},   {DNS_T_CNAME, "CNAME"}, {DNS_T_SOA, "SOA"}, {DNS_T_PTR, "PTR"},
    {DNS_T_MX, "MX"},   {DNS_T_TXT, "TXT"}, {DNS_T_AAAA, "AAAA"},   {DNS_T_ANY, "ANY"},
};

const char *dns_type_name(uint16_t type)
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(type_names); i++)
        if (type_names[i].type == type)
            return type_names[i].name;
    return NULL;
}

uint16_t dns_type_parse(const char *s)
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(type_names); i++)
        if (str_ieq(type_names[i].name, s))
            return type_names[i].type;
    return 0;
}

const char *dns_rcode_name(int rcode)
{
    static const char *const names[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    if (rcode >= 0 && (size_t)rcode < ARRAY_LEN(names))
        return names[rcode];
    return "RCODE?";
}

int dns_name_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la && a[la - 1] == '.')
        la--;
    if (lb && b[lb - 1] == '.')
        lb--;
    if (la != lb)
        return 0;
    while (la--) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return 1;
}

static size_t cat(char *out, size_t cap, size_t n, const char *s)
{
    if (n < cap)
        n += (size_t)snprintf(out + n, cap - n, "%s", s);
    return n < cap ? n : cap;
}

void dns_describe(const dns_msg_t *m, char *out, size_t cap)
{
    char tmp[DNS_MAX_NAME + 64];
    size_t n = 0;
    int i;

    out[0] = '\0';
    if (!(m->flags & DNS_F_QR)) {
        snprintf(tmp, sizeof tmp, "query 0x%04x%s", m->id, (m->flags & DNS_F_RD) ? " rd" : "");
        n = cat(out, cap, n, tmp);
    } else {
        snprintf(tmp, sizeof tmp, "response 0x%04x %s%s", m->id, dns_rcode_name(m->flags & 0xf),
                 (m->flags & DNS_F_AA) ? " aa" : "");
        n = cat(out, cap, n, tmp);
    }
    for (i = 0; i < m->nq; i++) {
        const char *tn = dns_type_name(m->q[i].type);
        if (tn)
            snprintf(tmp, sizeof tmp, " %s? %s", tn, m->q[i].name);
        else
            snprintf(tmp, sizeof tmp, " TYPE%u? %s", m->q[i].type, m->q[i].name);
        n = cat(out, cap, n, tmp);
    }
    if (m->flags & DNS_F_QR) {
        snprintf(tmp, sizeof tmp, " %u/%u/%u", m->ancount, m->nscount, m->arcount);
        n = cat(out, cap, n, tmp);
    }
    for (i = 0; i < m->nrr; i++) {
        const dns_rr_t *rr = &m->rr[i];
        const char *tn = dns_type_name(rr->type);
        if (rr->section != 1)
            continue;
        if (tn)
            snprintf(tmp, sizeof tmp, " %s %s", tn, rr->rdata);
        else
            snprintf(tmp, sizeof tmp, " TYPE%u %s", rr->type, rr->rdata);
        n = cat(out, cap, n, tmp);
    }
}

size_t dns_build_query(uint8_t *out, size_t cap, uint16_t id, const char *name, uint16_t type, int rd)
{
    wbuf_t b;
    wb_init(&b, out, cap);
    wb_be16(&b, id);
    wb_be16(&b, rd ? DNS_F_RD : 0);
    wb_be16(&b, 1);
    wb_be16(&b, 0);
    wb_be16(&b, 0);
    wb_be16(&b, 0);
    if (dns_write_name(&b, name) != 0)
        return 0;
    wb_be16(&b, type);
    wb_be16(&b, DNS_C_IN);
    return b.err ? 0 : b.len;
}

size_t dns_build_response(uint8_t *out, size_t cap, const dns_msg_t *q, int rcode, const ip4_t *answers,
                          int nans, uint32_t ttl)
{
    wbuf_t b;
    int i;
    uint16_t flags = (uint16_t)(DNS_F_QR | DNS_F_AA | (q->flags & DNS_F_RD) | (rcode & 0xf));

    wb_init(&b, out, cap);
    wb_be16(&b, q->id);
    wb_be16(&b, flags);
    wb_be16(&b, q->nq ? 1 : 0);
    wb_be16(&b, (uint16_t)nans);
    wb_be16(&b, 0);
    wb_be16(&b, 0);
    if (q->nq) {
        if (dns_write_name(&b, q->q[0].name) != 0)
            return 0;
        wb_be16(&b, q->q[0].type);
        wb_be16(&b, q->q[0].cls);
    }
    for (i = 0; i < nans; i++) {
        wb_be16(&b, 0xc000 | DNS_HLEN);
        wb_be16(&b, DNS_T_A);
        wb_be16(&b, DNS_C_IN);
        wb_be32(&b, ttl);
        wb_be16(&b, 4);
        wb_be32(&b, answers[i]);
    }
    return b.err ? 0 : b.len;
}
