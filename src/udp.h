#ifndef UDP_H
#define UDP_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"

#define UDP_HLEN 8

typedef struct {
    uint16_t sport;
    uint16_t dport;
    uint16_t len;
    uint16_t cksum;
    const uint8_t *payload;
    size_t plen;
    int cksum_ok; /* 1 aussi quand la somme est absente (0) */
} udp_hdr_t;

enum { UDP_OK = 0, UDP_ESHORT = -1, UDP_ELEN = -2, UDP_ECKSUM = -3 };

int udp_parse(const uint8_t *p, size_t len, ip4_t src, ip4_t dst, udp_hdr_t *u);
size_t udp_build(uint8_t *out, size_t cap, ip4_t src, ip4_t dst, uint16_t sport, uint16_t dport,
                 const uint8_t *data, size_t dlen, int with_cksum);
const char *udp_strerror(int err);
/* Nom de service bien connu ou NULL. */
const char *udp_port_name(uint16_t port);

#endif
