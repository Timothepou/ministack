#ifndef IPV4_H
#define IPV4_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"

#define IP4_HLEN 20
#define IP4_MAX_HLEN 60
#define IP4_MAX_LEN 65535

#define IPP_ICMP 1
#define IPP_TCP 6
#define IPP_UDP 17

#define IP4_RF 0x8000
#define IP4_DF 0x4000
#define IP4_MF 0x2000
#define IP4_OFFMASK 0x1fff

typedef struct {
    uint8_t version;
    uint8_t ihl; /* en mots de 32 bits */
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag; /* drapeaux + déplacement (unités de 8 octets) */
    uint8_t ttl;
    uint8_t proto;
    uint16_t cksum;
    ip4_t src;
    ip4_t dst;
    uint8_t opts[40];
    size_t opt_len;
} ip4_hdr_t;

enum {
    IP4_OK = 0,
    IP4_ESHORT = -1,
    IP4_EVERSION = -2,
    IP4_EHLEN = -3,
    IP4_ELEN = -4,
    IP4_ECKSUM = -5
};

int ip4_parse(const uint8_t *p, size_t len, ip4_hdr_t *h, int verify_cksum);
const char *ip4_strerror(int err);
void ip4_hdr_init(ip4_hdr_t *h, ip4_t src, ip4_t dst, uint8_t proto, uint8_t ttl, size_t payload_len);
/* Écrit l'en-tête (options comprises) et calcule la somme ; renvoie sa longueur ou 0. */
size_t ip4_build_hdr(uint8_t *out, size_t cap, ip4_hdr_t *h);
size_t ip4_hlen(const ip4_hdr_t *h);
size_t ip4_frag_offset(const ip4_hdr_t *h); /* en octets */
int ip4_is_fragment(const ip4_hdr_t *h);

/* Compteur d'identifiants IP, partagé par tout le processus. */
uint16_t ip4_next_id(void);
void ip4_set_next_id(uint16_t id);

/* Décrémente le TTL d'un datagramme en place (mise à jour incrémentale de la somme, RFC 1624).
 * Renvoie le nouveau TTL. */
uint8_t ip4_dec_ttl(uint8_t *pkt);
/* "NOP,RR{...},TS{...}" ; -1 si options malformées. */
int ip4_opts_describe(const uint8_t *opts, size_t len, char *out, size_t cap);
const char *ip_proto_name(uint8_t proto);

#endif
