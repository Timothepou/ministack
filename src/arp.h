#ifndef ARP_H
#define ARP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "addr.h"
#include "clock.h"

#define ARP_LEN 28
#define ARP_OP_REQUEST 1
#define ARP_OP_REPLY 2
#define ARP_CACHE_SIZE 8

typedef struct {
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t op;
    mac_t sha;
    ip4_t spa;
    mac_t tha;
    ip4_t tpa;
} arp_pkt_t;

enum { ARP_OK = 0, ARP_ESHORT = -1, ARP_EFORMAT = -2 };

int arp_parse(const uint8_t *p, size_t len, arp_pkt_t *a);
size_t arp_build(uint8_t *out, size_t cap, const arp_pkt_t *a);
void arp_make(arp_pkt_t *a, uint16_t op, const mac_t *sha, ip4_t spa, const mac_t *tha, ip4_t tpa);
/* Résumé d'une ligne : "who-has X tell Y", "X is-at M", "gratuitous X is-at M"... */
void arp_describe(const arp_pkt_t *a, char *out, size_t cap);

/* Cache ARP (unique pour le processus). */
typedef struct {
    ip4_t ip;
    mac_t mac;
    vtime_t updated;
    vtime_t used;
    int valid;
    int is_static;
} arp_entry_t;

void arp_cache_reset(void);
void arp_cache_set_timeout(vtime_t t);
vtime_t arp_cache_timeout(void);
/* 1 si trouvé (et non expiré), 0 sinon. */
int arp_cache_lookup(ip4_t ip, mac_t *out, vtime_t now);
/* Mise à jour RFC 826 : si only_existing, ne crée pas d'entrée. Renvoie 1 si l'entrée existait,
 * 0 si elle a été créée, -1 si rien n'a été fait. */
int arp_cache_update(ip4_t ip, const mac_t *mac, vtime_t now, int only_existing);
int arp_cache_add_static(ip4_t ip, const mac_t *mac);
int arp_cache_remove(ip4_t ip);
/* Supprime les entrées dynamiques expirées ; renvoie leur nombre. */
int arp_cache_expire(vtime_t now);
int arp_cache_count(void);
const arp_entry_t *arp_cache_slot(int i);
void arp_cache_dump(FILE *f, vtime_t now);

#endif
