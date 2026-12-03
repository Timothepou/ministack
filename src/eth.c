#include "eth.h"

#include <string.h>

#include "buf.h"

int eth_parse(const uint8_t *p, size_t len, eth_hdr_t *h)
{
    if (len < ETH_HLEN)
        return -1;
    memcpy(h->dst.b, p, 6);
    memcpy(h->src.b, p + 6, 6);
    h->type = get_be16(p + 12);
    h->has_vlan = 0;
    h->vlan_id = 0;
    h->vlan_pcp = 0;
    h->hlen = ETH_HLEN;
    if (h->type == ETHERTYPE_VLAN) {
        uint16_t tci;
        if (len < ETH_VLAN_HLEN)
            return -1;
        tci = get_be16(p + 14);
        h->has_vlan = 1;
        h->vlan_pcp = (uint8_t)(tci >> 13);
        h->vlan_id = tci & 0x0fff;
        h->type = get_be16(p + 16);
        h->hlen = ETH_VLAN_HLEN;
    }
    return 0;
}

size_t eth_build(uint8_t *out, size_t cap, const mac_t *dst, const mac_t *src, uint16_t type)
{
    if (cap < ETH_HLEN)
        return 0;
    memcpy(out, dst->b, 6);
    memcpy(out + 6, src->b, 6);
    put_be16(out + 12, type);
    return ETH_HLEN;
}

size_t eth_pad(uint8_t *frame, size_t len, size_t cap)
{
    if (len >= ETH_MIN_FRAME || cap < ETH_MIN_FRAME)
        return len;
    memset(frame + len, 0, ETH_MIN_FRAME - len);
    return ETH_MIN_FRAME;
}

const char *ethertype_name(uint16_t type)
{
    switch (type) {
    case ETHERTYPE_IPV4:
        return "IPv4";
    case ETHERTYPE_ARP:
        return "ARP";
    case ETHERTYPE_VLAN:
        return "802.1Q";
    case ETHERTYPE_IPV6:
        return "IPv6";
    default:
        return NULL;
    }
}
