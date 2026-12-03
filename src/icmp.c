#include "icmp.h"

#include <string.h>

#include "buf.h"
#include "cksum.h"

int icmp_parse(const uint8_t *p, size_t len, icmp_msg_t *m)
{
    if (len < ICMP_HLEN)
        return ICMP_ESHORT;
    m->type = p[0];
    m->code = p[1];
    m->cksum = get_be16(p + 2);
    m->rest = get_be32(p + 4);
    m->payload = p + ICMP_HLEN;
    m->plen = len - ICMP_HLEN;
    m->cksum_ok = cksum(p, len) == 0;
    return m->cksum_ok ? ICMP_OK : ICMP_ECKSUM;
}

uint16_t icmp_echo_id(const icmp_msg_t *m)
{
    return (uint16_t)(m->rest >> 16);
}

uint16_t icmp_echo_seq(const icmp_msg_t *m)
{
    return (uint16_t)m->rest;
}

size_t icmp_build(uint8_t *out, size_t cap, uint8_t type, uint8_t code, uint32_t rest, const uint8_t *data,
                  size_t dlen)
{
    if (cap < ICMP_HLEN + dlen)
        return 0;
    out[0] = type;
    out[1] = code;
    put_be16(out + 2, 0);
    put_be32(out + 4, rest);
    if (dlen)
        memmove(out + ICMP_HLEN, data, dlen);
    put_be16(out + 2, cksum(out, ICMP_HLEN + dlen));
    return ICMP_HLEN + dlen;
}

size_t icmp_build_echo(uint8_t *out, size_t cap, int reply, uint16_t id, uint16_t seq, const uint8_t *data,
                       size_t dlen)
{
    return icmp_build(out, cap, reply ? ICMP_ECHO_REPLY : ICMP_ECHO_REQUEST, 0, ((uint32_t)id << 16) | seq, data,
                      dlen);
}

size_t icmp_build_error(uint8_t *out, size_t cap, uint8_t type, uint8_t code, uint32_t rest, const uint8_t *orig,
                        size_t orig_len)
{
    size_t hlen, n;
    if (orig_len < 20)
        return 0;
    hlen = (size_t)(orig[0] & 0x0f) * 4;
    if (hlen < 20)
        hlen = 20;
    n = hlen + 8;
    if (n > orig_len)
        n = orig_len;
    return icmp_build(out, cap, type, code, rest, orig, n);
}

const char *icmp_type_name(uint8_t type, uint8_t code)
{
    switch (type) {
    case ICMP_ECHO_REPLY:
        return "echo reply";
    case ICMP_ECHO_REQUEST:
        return "echo request";
    case ICMP_DEST_UNREACH:
        switch (code) {
        case ICMP_NET_UNREACH:
            return "net unreachable";
        case ICMP_HOST_UNREACH:
            return "host unreachable";
        case ICMP_PROTO_UNREACH:
            return "protocol unreachable";
        case ICMP_PORT_UNREACH:
            return "port unreachable";
        case ICMP_FRAG_NEEDED:
            return "fragmentation needed";
        default:
            return "destination unreachable";
        }
    case ICMP_SOURCE_QUENCH:
        return "source quench";
    case ICMP_REDIRECT:
        return "redirect";
    case ICMP_TIME_EXCEEDED:
        return code == ICMP_EXC_FRAGTIME ? "time exceeded in reassembly" : "time exceeded in-transit";
    case ICMP_PARAM_PROBLEM:
        return "parameter problem";
    case ICMP_TIMESTAMP:
        return "timestamp request";
    case ICMP_TIMESTAMP_REPLY:
        return "timestamp reply";
    default:
        return "unknown";
    }
}

int icmp_is_error(uint8_t type)
{
    return type == ICMP_DEST_UNREACH || type == ICMP_SOURCE_QUENCH || type == ICMP_REDIRECT ||
           type == ICMP_TIME_EXCEEDED || type == ICMP_PARAM_PROBLEM;
}
