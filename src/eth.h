#ifndef ETH_H
#define ETH_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"

#define ETH_HLEN 14
#define ETH_VLAN_HLEN 18
#define ETH_MIN_FRAME 60
#define ETH_MTU 1500
#define ETH_MAX_FRAME (ETH_VLAN_HLEN + ETH_MTU)

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_IPV6 0x86dd

typedef struct {
    mac_t dst;
    mac_t src;
    uint16_t type; /* type après l'éventuelle étiquette 802.1Q */
    int has_vlan;
    uint16_t vlan_id;
    uint8_t vlan_pcp;
    size_t hlen;
} eth_hdr_t;

int eth_parse(const uint8_t *p, size_t len, eth_hdr_t *h);
size_t eth_build(uint8_t *out, size_t cap, const mac_t *dst, const mac_t *src, uint16_t type);
/* Complète la trame avec des zéros jusqu'à ETH_MIN_FRAME ; renvoie la nouvelle longueur. */
size_t eth_pad(uint8_t *frame, size_t len, size_t cap);
const char *ethertype_name(uint16_t type);

#endif
