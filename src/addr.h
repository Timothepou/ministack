#ifndef ADDR_H
#define ADDR_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t b[6];
} mac_t;

/* Adresse IPv4 dans l'ordre de l'hôte (10.0.0.1 == 0x0a000001). */
typedef uint32_t ip4_t;

#define MAC_STRLEN 18
#define IP4_STRLEN 16
#define IP4_BROADCAST 0xffffffffu

extern const mac_t MAC_BROADCAST;
extern const mac_t MAC_ZERO;

int mac_parse(const char *s, mac_t *out);
void mac_format(const mac_t *m, char out[MAC_STRLEN]);
int mac_eq(const mac_t *a, const mac_t *b);
int mac_is_broadcast(const mac_t *m);
int mac_is_multicast(const mac_t *m);

int ip4_aton(const char *s, ip4_t *out);
void ip4_format(ip4_t a, char out[IP4_STRLEN]);
/* Tampon statique partagé : valable jusqu'au prochain appel. */
const char *ip4_ntoa(ip4_t a);

/* "a.b.c.d/len" ou "a.b.c.d" (len = 32). L'adresse n'est pas masquée. */
int cidr_parse(const char *s, ip4_t *addr, int *len);
ip4_t ip4_netmask(int len);
int ip4_in_prefix(ip4_t a, ip4_t net, int len);
/* Longueur de préfixe d'un masque contigu, -1 sinon. */
int ip4_mask_len(ip4_t mask);
/* Classe d'adresse pour l'affichage : "unicast", "loopback", "multicast", "broadcast", "zero". */
const char *ip4_kind(ip4_t a);

#endif
