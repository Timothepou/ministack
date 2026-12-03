#include "udp.h"

#include <string.h>

#include "buf.h"
#include "cksum.h"
#include "ipv4.h"

int udp_parse(const uint8_t *p, size_t len, ip4_t src, ip4_t dst, udp_hdr_t *u)
{
    if (len < UDP_HLEN)
        return UDP_ESHORT;
    u->sport = get_be16(p);
    u->dport = get_be16(p + 2);
    u->len = get_be16(p + 4);
    u->cksum = get_be16(p + 6);
    if (u->len < UDP_HLEN || u->len > len)
        return UDP_ELEN;
    u->payload = p + UDP_HLEN;
    u->plen = u->len - UDP_HLEN;
    u->cksum_ok = u->cksum == 0 || cksum_l4(src, dst, IPP_UDP, p, u->len) == 0;
    return u->cksum_ok ? UDP_OK : UDP_ECKSUM;
}

size_t udp_build(uint8_t *out, size_t cap, ip4_t src, ip4_t dst, uint16_t sport, uint16_t dport,
                 const uint8_t *data, size_t dlen, int with_cksum)
{
    size_t len = UDP_HLEN + dlen;
    if (cap < len || len > 0xffff)
        return 0;
    put_be16(out, sport);
    put_be16(out + 2, dport);
    put_be16(out + 4, (uint16_t)len);
    put_be16(out + 6, 0);
    if (dlen)
        memmove(out + UDP_HLEN, data, dlen);
    if (with_cksum) {
        uint16_t c = cksum_l4(src, dst, IPP_UDP, out, len);
        put_be16(out + 6, c ? c : 0xffff);
    }
    return len;
}

const char *udp_strerror(int err)
{
    switch (err) {
    case UDP_OK:
        return "ok";
    case UDP_ESHORT:
        return "truncated header";
    case UDP_ELEN:
        return "bad length";
    case UDP_ECKSUM:
        return "bad checksum";
    default:
        return "unknown error";
    }
}

const char *udp_port_name(uint16_t port)
{
    switch (port) {
    case 7:
        return "echo";
    case 9:
        return "discard";
    case 53:
        return "domain";
    case 67:
        return "bootps";
    case 68:
        return "bootpc";
    case 69:
        return "tftp";
    case 123:
        return "ntp";
    case 161:
        return "snmp";
    case 514:
        return "syslog";
    default:
        return NULL;
    }
}
