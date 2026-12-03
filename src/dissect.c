#include "dissect.h"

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

void hexdump(FILE *out, const uint8_t *data, size_t len, const char *indent)
{
    size_t off, i;
    for (off = 0; off < len; off += 16) {
        size_t n = len - off < 16 ? len - off : 16;
        fprintf(out, "%s%04zx ", indent, off);
        for (i = 0; i < 16; i++) {
            if (i % 2 == 0)
                fputc(' ', out);
            if (i < n)
                fprintf(out, "%02x", data[off + i]);
            else
                fputs("  ", out);
        }
        fputs("  ", out);
        for (i = 0; i < n; i++) {
            uint8_t c = data[off + i];
            fputc(c >= 0x20 && c < 0x7f ? c : '.', out);
        }
        fputc('\n', out);
    }
}

static void endpoint(char *out, size_t cap, ip4_t a, uint16_t port)
{
    char ip[IP4_STRLEN];
    ip4_format(a, ip);
    snprintf(out, cap, "%s.%u", ip, port);
}

/* ---- ICMP ---- */

static void dissect_icmp(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const ip4_hdr_t *ih,
                         const uint8_t *p, size_t len)
{
    icmp_msg_t m;
    int rc = icmp_parse(p, len, &m);
    char a[IP4_STRLEN], b[IP4_STRLEN];

    ip4_format(ih->src, a);
    ip4_format(ih->dst, b);
    st->icmp++;
    if (rc == ICMP_ESHORT) {
        fprintf(out, "IP %s > %s: ICMP [malformed: truncated header]\n", a, b);
        st->malformed++;
        return;
    }
    fprintf(out, "IP %s > %s: ICMP %s", a, b, icmp_type_name(m.type, m.code));
    switch (m.type) {
    case ICMP_ECHO_REQUEST:
    case ICMP_ECHO_REPLY:
        fprintf(out, " id %u seq %u len %zu", icmp_echo_id(&m), icmp_echo_seq(&m), m.plen);
        break;
    case ICMP_DEST_UNREACH:
    case ICMP_TIME_EXCEEDED:
    case ICMP_PARAM_PROBLEM:
    case ICMP_SOURCE_QUENCH:
    case ICMP_REDIRECT: {
        ip4_hdr_t orig;
        if (m.type == ICMP_DEST_UNREACH && m.code == ICMP_FRAG_NEEDED)
            fprintf(out, " mtu %u", m.rest & 0xffff);
        if (m.type == ICMP_REDIRECT)
            fprintf(out, " to %s", ip4_ntoa(m.rest));
        if (m.plen >= IP4_HLEN) {
            /* l'en-tête d'origine est tronqué : on ne vérifie ni longueur ni somme */
            union {
                uint8_t raw[IP4_MAX_HLEN + 8];
            } copy;
            size_t n = m.plen < sizeof copy.raw ? m.plen : sizeof copy.raw;
            memcpy(copy.raw, m.payload, n);
            put_be16(copy.raw + 2, (uint16_t)n);
            if (ip4_parse(copy.raw, n, &orig, 0) == IP4_OK) {
                char oa[IP4_STRLEN], ob[IP4_STRLEN];
                const char *pn = ip_proto_name(orig.proto);
                size_t ohl = (size_t)orig.ihl * 4;
                ip4_format(orig.src, oa);
                ip4_format(orig.dst, ob);
                if ((orig.proto == IPP_UDP || orig.proto == IPP_TCP) && n >= ohl + 4)
                    fprintf(out, " [orig %s %s.%u > %s.%u]", pn, oa, get_be16(copy.raw + ohl), ob,
                            get_be16(copy.raw + ohl + 2));
                else if (pn)
                    fprintf(out, " [orig %s %s > %s]", pn, oa, ob);
                else
                    fprintf(out, " [orig proto %u %s > %s]", orig.proto, oa, ob);
            }
        }
        break;
    }
    default:
        fprintf(out, " type %u code %u len %zu", m.type, m.code, m.plen);
        break;
    }
    if (rc == ICMP_ECKSUM) {
        fputs(" [bad icmp cksum]", out);
        st->bad_cksum++;
    }
    fputc('\n', out);
    if (o->verbose)
        fprintf(out, "    icmp type %u code %u cksum 0x%04x [%s]\n", m.type, m.code, m.cksum,
                m.cksum_ok ? "ok" : "bad");
}

/* ---- DNS ---- */

static void dissect_dns_body(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const uint8_t *p,
                             size_t len)
{
    dns_msg_t *m = xmalloc(sizeof *m);
    int rc = dns_parse(p, len, m);
    char desc[1024];
    int i;

    st->dns++;
    if (rc != DNS_OK) {
        fprintf(out, " DNS [malformed: %s]", dns_strerror(rc));
        st->malformed++;
        free(m);
        return;
    }
    dns_describe(m, desc, sizeof desc);
    fprintf(out, " DNS %s", desc);
    if (o->verbose) {
        fputc('\n', out);
        fprintf(out, "    dns id 0x%04x flags 0x%04x qd %u an %u ns %u ar %u", m->id, m->flags, m->qdcount,
                m->ancount, m->nscount, m->arcount);
        for (i = 0; i < m->nrr; i++) {
            static const char *const sec[] = {"", "an", "ns", "ar"};
            const dns_rr_t *rr = &m->rr[i];
            const char *tn = dns_type_name(rr->type);
            fprintf(out, "\n    %s %s ", sec[rr->section], rr->name);
            if (tn)
                fprintf(out, "%s", tn);
            else
                fprintf(out, "TYPE%u", rr->type);
            fprintf(out, " %s ttl %u", rr->rdata, rr->ttl);
        }
    }
    free(m);
}

/* ---- UDP ---- */

static void dissect_udp(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const ip4_hdr_t *ih,
                        const uint8_t *p, size_t len)
{
    udp_hdr_t u;
    int rc = udp_parse(p, len, ih->src, ih->dst, &u);
    char a[40], b[40];

    st->udp++;
    if (rc == UDP_ESHORT || rc == UDP_ELEN) {
        char sa[IP4_STRLEN], sb[IP4_STRLEN];
        ip4_format(ih->src, sa);
        ip4_format(ih->dst, sb);
        fprintf(out, "IP %s > %s: UDP [malformed: %s]\n", sa, sb, udp_strerror(rc));
        st->malformed++;
        return;
    }
    endpoint(a, sizeof a, ih->src, u.sport);
    endpoint(b, sizeof b, ih->dst, u.dport);
    fprintf(out, "IP %s > %s: UDP len %zu", a, b, u.plen);
    if (u.sport == DNS_PORT || u.dport == DNS_PORT)
        dissect_dns_body(out, o, st, u.payload, u.plen);
    if (rc == UDP_ECKSUM) {
        fputs(" [bad udp cksum]", out);
        st->bad_cksum++;
    }
    fputc('\n', out);
    if (o->verbose) {
        if (u.cksum == 0)
            fputs("    udp cksum none\n", out);
        else
            fprintf(out, "    udp cksum 0x%04x [%s]\n", u.cksum, u.cksum_ok ? "ok" : "bad");
    }
}

/* ---- TCP ---- */

static void dissect_tcp(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const ip4_hdr_t *ih,
                        const uint8_t *p, size_t len)
{
    tcp_seg_t s;
    int rc = tcp_parse(p, len, ih->src, ih->dst, &s);
    char a[40], b[40], flags[12], opts[256];

    st->tcp++;
    if (rc == TCP_ESHORT || rc == TCP_EOFF) {
        char sa[IP4_STRLEN], sb[IP4_STRLEN];
        ip4_format(ih->src, sa);
        ip4_format(ih->dst, sb);
        fprintf(out, "IP %s > %s: TCP [malformed: %s]\n", sa, sb, tcp_strerror(rc));
        st->malformed++;
        return;
    }
    endpoint(a, sizeof a, ih->src, s.sport);
    endpoint(b, sizeof b, ih->dst, s.dport);
    tcp_flags_str(s.flags, flags);
    fprintf(out, "IP %s > %s: TCP [%s] seq %u", a, b, flags, s.seq);
    if (s.flags & TH_ACK)
        fprintf(out, " ack %u", s.ack);
    fprintf(out, " win %u", s.win);
    tcp_opts_describe(&s, opts, sizeof opts);
    if (opts[0])
        fprintf(out, " <%s>", opts);
    fprintf(out, " len %zu", s.plen);
    if (rc == TCP_ECKSUM) {
        fputs(" [bad tcp cksum]", out);
        st->bad_cksum++;
    }
    fputc('\n', out);
    if (o->verbose) {
        fprintf(out, "    tcp hlen %u cksum 0x%04x [%s] urg %u\n", (unsigned)s.doff * 4, s.cksum,
                s.cksum_ok ? "ok" : "bad", s.urg);
        if (s.plen) {
            size_t i, n = s.plen < 32 ? s.plen : 32;
            fputs("    data \"", out);
            for (i = 0; i < n; i++) {
                uint8_t c = s.payload[i];
                if (c == '\n')
                    fputs("\\n", out);
                else if (c == '\r')
                    fputs("\\r", out);
                else if (c == '"' || c == '\\')
                    fprintf(out, "\\%c", c);
                else if (c >= 0x20 && c < 0x7f)
                    fputc(c, out);
                else
                    fprintf(out, "\\x%02x", c);
            }
            fprintf(out, "\"%s\n", s.plen > n ? "..." : "");
        }
    }
}

/* ---- IPv4 ---- */

static void dissect_ipv4(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const uint8_t *p, size_t len)
{
    ip4_hdr_t h;
    int rc = ip4_parse(p, len, &h, 1);
    int bad_cksum = 0;
    size_t hlen, plen;
    char a[IP4_STRLEN], b[IP4_STRLEN];

    st->ipv4++;
    if (rc == IP4_ECKSUM) {
        bad_cksum = 1;
        rc = IP4_OK;
    }
    if (rc != IP4_OK) {
        fprintf(out, "IP [malformed: %s]\n", ip4_strerror(rc));
        st->malformed++;
        return;
    }
    if (bad_cksum)
        st->bad_cksum++;
    hlen = (size_t)h.ihl * 4;
    plen = h.total_len - hlen;
    ip4_format(h.src, a);
    ip4_format(h.dst, b);

    if (ip4_is_fragment(&h)) {
        const char *pn = ip_proto_name(h.proto);
        st->frags++;
        fprintf(out, "IP %s > %s: frag id %u off %zu len %zu%s proto ", a, b, h.id, ip4_frag_offset(&h), plen,
                (h.frag & IP4_MF) ? " +" : "");
        if (pn)
            fprintf(out, "%s", pn);
        else
            fprintf(out, "%u", h.proto);
        fprintf(out, "%s\n", bad_cksum ? " [bad ip cksum]" : "");
    } else if (bad_cksum) {
        fprintf(out, "IP %s > %s: proto %u len %zu [bad ip cksum]\n", a, b, h.proto, plen);
    } else {
        switch (h.proto) {
        case IPP_ICMP:
            dissect_icmp(out, o, st, &h, p + hlen, plen);
            break;
        case IPP_UDP:
            dissect_udp(out, o, st, &h, p + hlen, plen);
            break;
        case IPP_TCP:
            dissect_tcp(out, o, st, &h, p + hlen, plen);
            break;
        default: {
            const char *pn = ip_proto_name(h.proto);
            st->other++;
            fprintf(out, "IP %s > %s: proto %u", a, b, h.proto);
            if (pn)
                fprintf(out, " (%s)", pn);
            fprintf(out, " len %zu\n", plen);
            break;
        }
        }
    }
    if (o->verbose) {
        char flags[16] = "";
        char opts[256];
        if (h.frag & IP4_RF)
            strcat(flags, "R");
        if (h.frag & IP4_DF)
            strcat(flags, "D");
        if (h.frag & IP4_MF)
            strcat(flags, "M");
        fprintf(out, "    ip tos 0x%02x ttl %u id %u flags [%s] off %zu len %u cksum 0x%04x [%s]", h.tos, h.ttl,
                h.id, flags[0] ? flags : "none", ip4_frag_offset(&h), h.total_len, h.cksum,
                bad_cksum ? "bad" : "ok");
        if (h.opt_len) {
            if (ip4_opts_describe(h.opts, h.opt_len, opts, sizeof opts) == 0)
                fprintf(out, " opts %s", opts);
            else
                fputs(" opts [malformed]", out);
        }
        fputc('\n', out);
    }
}

static void dissect_arp(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, const uint8_t *p, size_t len)
{
    arp_pkt_t a;
    int rc = arp_parse(p, len, &a);
    char desc[128];

    st->arp++;
    if (rc != ARP_OK) {
        fprintf(out, "ARP [malformed: %s]\n", rc == ARP_ESHORT ? "truncated" : "unsupported format");
        st->malformed++;
        return;
    }
    arp_describe(&a, desc, sizeof desc);
    fprintf(out, "ARP %s\n", desc);
    if (o->verbose) {
        char sha[MAC_STRLEN], tha[MAC_STRLEN], spa[IP4_STRLEN], tpa[IP4_STRLEN];
        mac_format(&a.sha, sha);
        mac_format(&a.tha, tha);
        ip4_format(a.spa, spa);
        ip4_format(a.tpa, tpa);
        fprintf(out, "    arp op %u sha %s spa %s tha %s tpa %s\n", a.op, sha, spa, tha, tpa);
    }
}

void dissect_frame(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, uint32_t idx, uint64_t ts_us,
                   const uint8_t *data, size_t caplen, size_t origlen)
{
    char ts[32];
    eth_hdr_t e;

    st->frames++;
    st->bytes += (unsigned)origlen;
    if (caplen < origlen)
        st->truncated++;
    format_time(ts_us, ts, sizeof ts);
    fprintf(out, "#%u %s ", idx, ts);
    if (o->raw_ip) {
        if (caplen >= 1 && (data[0] >> 4) == 4)
            dissect_ipv4(out, o, st, data, caplen);
        else {
            fprintf(out, "RAW [not IPv4] len %zu\n", origlen);
            st->other++;
        }
    } else if (eth_parse(data, caplen, &e) != 0) {
        fprintf(out, "ETH [malformed: frame too short] len %zu\n", origlen);
        st->malformed++;
    } else {
        const uint8_t *p = data + e.hlen;
        size_t len = caplen - e.hlen;
        switch (e.type) {
        case ETHERTYPE_ARP:
            dissect_arp(out, o, st, p, len);
            break;
        case ETHERTYPE_IPV4:
            dissect_ipv4(out, o, st, p, len);
            break;
        default: {
            char s[MAC_STRLEN], d[MAC_STRLEN];
            const char *tn = ethertype_name(e.type);
            mac_format(&e.src, s);
            mac_format(&e.dst, d);
            fprintf(out, "%s > %s ethertype 0x%04x", s, d, e.type);
            if (tn)
                fprintf(out, " (%s)", tn);
            fprintf(out, " len %zu\n", origlen);
            st->other++;
            break;
        }
        }
        if (o->verbose) {
            char s[MAC_STRLEN], d[MAC_STRLEN];
            mac_format(&e.src, s);
            mac_format(&e.dst, d);
            fprintf(out, "    eth %s > %s type 0x%04x", s, d, e.type);
            if (e.has_vlan)
                fprintf(out, " vlan %u pcp %u", e.vlan_id, e.vlan_pcp);
            fputc('\n', out);
        }
    }
    if (caplen < origlen)
        fprintf(out, "    [captured %zu of %zu bytes]\n", caplen, origlen);
    if (o->hex)
        hexdump(out, data, caplen, "    ");
}

unsigned dissect_classify(const uint8_t *data, size_t len, int raw_ip)
{
    unsigned m = 0;
    const uint8_t *p = data;
    ip4_hdr_t h;
    size_t hlen;

    if (!raw_ip) {
        eth_hdr_t e;
        if (eth_parse(data, len, &e) != 0)
            return 0;
        m |= PROTO_ETH;
        if (e.type == ETHERTYPE_ARP)
            return m | PROTO_ARP;
        if (e.type != ETHERTYPE_IPV4)
            return m;
        p += e.hlen;
        len -= e.hlen;
    }
    if (ip4_parse(p, len, &h, 0) != IP4_OK)
        return m;
    m |= PROTO_IP;
    if (ip4_is_fragment(&h)) {
        m |= PROTO_FRAG;
        if (ip4_frag_offset(&h) != 0)
            return m;
    }
    hlen = (size_t)h.ihl * 4;
    switch (h.proto) {
    case IPP_ICMP:
        m |= PROTO_ICMP;
        break;
    case IPP_TCP:
        m |= PROTO_TCP;
        break;
    case IPP_UDP:
        m |= PROTO_UDP;
        if (h.total_len >= hlen + 4) {
            uint16_t sp = get_be16(p + hlen), dp = get_be16(p + hlen + 2);
            if (sp == DNS_PORT || dp == DNS_PORT)
                m |= PROTO_DNS;
        }
        break;
    default:
        break;
    }
    return m;
}

unsigned dissect_proto_parse(const char *name)
{
    static const struct {
        const char *n;
        unsigned m;
    } tab[] = {{"eth", PROTO_ETH}, {"arp", PROTO_ARP}, {"ip", PROTO_IP},     {"icmp", PROTO_ICMP},
               {"udp", PROTO_UDP}, {"tcp", PROTO_TCP}, {"dns", PROTO_DNS}, {"frag", PROTO_FRAG}};
    size_t i;
    for (i = 0; i < ARRAY_LEN(tab); i++)
        if (str_ieq(name, tab[i].n))
            return tab[i].m;
    return 0;
}

void dissect_stats_print(FILE *out, const dissect_stats_t *st)
{
    fprintf(out, "%u frames, %u bytes\n", st->frames, st->bytes);
    fprintf(out, "  arp %u ipv4 %u icmp %u udp %u tcp %u dns %u frag %u other %u\n", st->arp, st->ipv4, st->icmp,
            st->udp, st->tcp, st->dns, st->frags, st->other);
    fprintf(out, "  malformed %u bad-cksum %u truncated %u\n", st->malformed, st->bad_cksum, st->truncated);
}
