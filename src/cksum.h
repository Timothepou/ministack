#ifndef CKSUM_H
#define CKSUM_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"

/* Somme Internet (RFC 1071) en deux temps : accumulation puis repli. */
uint32_t cksum_add(uint32_t sum, const void *data, size_t len);
uint16_t cksum_fold(uint32_t sum);
uint16_t cksum(const void *data, size_t len);
/* Pseudo-en-tête IPv4 pour TCP/UDP. */
uint32_t cksum_pseudo(ip4_t src, ip4_t dst, uint8_t proto, uint16_t len);
/* Somme d'un segment avec son pseudo-en-tête : 0 si le segment est intact. */
uint16_t cksum_l4(ip4_t src, ip4_t dst, uint8_t proto, const void *seg, size_t len);

#endif
