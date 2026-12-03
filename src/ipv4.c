#include "ipv4.h"

#include <stdio.h>
#include <string.h>

#include "buf.h"
#include "cksum.h"

union vhl {
    uint8_t byte;
    struct {
        unsigned int ihl : 4;
        unsigned int version : 4;
    } f;
};

static uint16_t g_next_id = 1;

uint16_t ip4_next_id(void)
{
    return g_next_id++;
}

void ip4_set_next_id(uint16_t id)
{
    g_next_id = id;
}

int ip4_parse(const uint8_t *p, size_t len, ip4_hdr_t *h, int verify_cksum)
{
    union vhl v;
    size_t hlen;

    if (len < IP4_HLEN)
        return IP4_ESHORT;
    v.byte = p[0];
    h->version = (uint8_t)v.f.version;
    h->ihl = (uint8_t)v.f.ihl;
    if (h->version != 4)
        return IP4_EVERSION;
    hlen = (size_t)h->ihl * 4;
    if (hlen < IP4_HLEN || hlen > len)
        return IP4_EHLEN;
    h->tos = p[1];
    h->total_len = get_be16(p + 2);
    h->id = get_be16(p + 4);
    h->frag = get_be16(p + 6);
    h->ttl = p[8];
    h->proto = p[9];
    h->cksum = get_be16(p + 10);
    h->src = get_be32(p + 12);
    h->dst = get_be32(p + 16);
    h->opt_len = hlen - IP4_HLEN;
    memcpy(h->opts, p + IP4_HLEN, h->opt_len);
    if (h->total_len < hlen || h->total_len > len)
        return IP4_ELEN;
    if (verify_cksum && cksum(p, hlen) != 0)
        return IP4_ECKSUM;
    return IP4_OK;
}

const char *ip4_strerror(int err)
{
    switch (err) {
    case IP4_OK:
        return "ok";
    case IP4_ESHORT:
        return "truncated header";
    case IP4_EVERSION:
        return "bad version";
    case IP4_EHLEN:
        return "bad header length";
    case IP4_ELEN:
        return "bad total length";
    case IP4_ECKSUM:
        return "bad header checksum";
    default:
        return "unknown error";
    }
}

void ip4_hdr_init(ip4_hdr_t *h, ip4_t src, ip4_t dst, uint8_t proto, uint8_t ttl, size_t payload_len)
{
    memset(h, 0, sizeof *h);
    h->version = 4;
    h->ihl = 5;
    h->total_len = (uint16_t)(IP4_HLEN + payload_len);
    h->ttl = ttl;
    h->proto = proto;
    h->src = src;
    h->dst = dst;
}

size_t ip4_hlen(const ip4_hdr_t *h)
{
    return IP4_HLEN + ((h->opt_len + 3) & ~(size_t)3);
}

size_t ip4_build_hdr(uint8_t *out, size_t cap, ip4_hdr_t *h)
{
    union vhl v;
    size_t hlen = ip4_hlen(h);

    if (cap < hlen || hlen > IP4_MAX_HLEN)
        return 0;
    v.byte = 0;
    v.f.version = 4;
    v.f.ihl = (unsigned)(hlen / 4);
    h->ihl = (uint8_t)(hlen / 4);
    out[0] = v.byte;
    out[1] = h->tos;
    put_be16(out + 2, h->total_len);
    put_be16(out + 4, h->id);
    put_be16(out + 6, h->frag);
    out[8] = h->ttl;
    out[9] = h->proto;
    put_be16(out + 10, 0);
    put_be32(out + 12, h->src);
    put_be32(out + 16, h->dst);
    memset(out + IP4_HLEN, 0, hlen - IP4_HLEN);
    memcpy(out + IP4_HLEN, h->opts, h->opt_len);
    h->cksum = cksum(out, hlen);
    put_be16(out + 10, h->cksum);
    return hlen;
}

size_t ip4_frag_offset(const ip4_hdr_t *h)
{
    return (size_t)(h->frag & IP4_OFFMASK) * 8;
}

int ip4_is_fragment(const ip4_hdr_t *h)
{
    return (h->frag & (IP4_MF | IP4_OFFMASK)) != 0;
}

uint8_t ip4_dec_ttl(uint8_t *pkt)
{
    uint16_t old_word = get_be16(pkt + 8);
    uint16_t new_word;
    uint32_t sum;

    pkt[8]--;
    new_word = get_be16(pkt + 8);
    /* HC' = ~(~HC + ~m + m') */
    sum = (uint16_t)~get_be16(pkt + 10);
    sum += (uint16_t)~old_word;
    sum += new_word;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    put_be16(pkt + 10, (uint16_t)~sum);
    return pkt[8];
}

static size_t append(char *out, size_t cap, size_t pos, const char *s)
{
    size_t n = strlen(s);
    if (pos < cap) {
        size_t k = cap - pos - 1 < n ? cap - pos - 1 : n;
        memcpy(out + pos, s, k);
        out[pos + k] = '\0';
    }
    return pos + n;
}

int ip4_opts_describe(const uint8_t *opts, size_t len, char *out, size_t cap)
{
    size_t i = 0, pos = 0;
    char tmp[64];

    if (cap)
        out[0] = '\0';
    while (i < len) {
        uint8_t type = opts[i];
        uint8_t olen;
        if (pos)
            pos = append(out, cap, pos, ",");
        if (type == 0) {
            pos = append(out, cap, pos, "EOL");
            break;
        }
        if (type == 1) {
            pos = append(out, cap, pos, "NOP");
            i++;
            continue;
        }
        if (i + 1 >= len)
            return -1;
        olen = opts[i + 1];
        if (olen < 2 || i + olen > len)
            return -1;
        switch (type) {
        case 7: { /* record route */
            size_t j;
            uint8_t ptr = olen >= 3 ? opts[i + 2] : 0;
            pos = append(out, cap, pos, "RR{");
            for (j = 3; j + 4 <= olen; j += 4) {
                if (j + 1 >= ptr)
                    break;
                if (j > 3)
                    pos = append(out, cap, pos, " ");
                pos = append(out, cap, pos, ip4_ntoa(get_be32(opts + i + j)));
            }
            pos = append(out, cap, pos, "}");
            break;
        }
        case 68: /* timestamp */
            snprintf(tmp, sizeof tmp, "TS{len=%u}", olen);
            pos = append(out, cap, pos, tmp);
            break;
        case 148: /* router alert */
            pos = append(out, cap, pos, "RA");
            break;
        default:
            snprintf(tmp, sizeof tmp, "opt%u{len=%u}", type, olen);
            pos = append(out, cap, pos, tmp);
            break;
        }
        i += olen;
    }
    return 0;
}

const char *ip_proto_name(uint8_t proto)
{
    switch (proto) {
    case IPP_ICMP:
        return "ICMP";
    case IPP_TCP:
        return "TCP";
    case IPP_UDP:
        return "UDP";
    case 2:
        return "IGMP";
    case 47:
        return "GRE";
    case 50:
        return "ESP";
    case 89:
        return "OSPF";
    default:
        return NULL;
    }
}
