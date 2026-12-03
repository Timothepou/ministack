#ifndef FRAG_H
#define FRAG_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"
#include "clock.h"

/* ---- fragmentation ---- */

enum { FRAG_EDF = -1, FRAG_EMTU = -2, FRAG_EINVAL = -3, FRAG_EEMIT = -4 };

typedef int (*frag_emit_fn)(void *ctx, const uint8_t *pkt, size_t len);

/* Découpe un datagramme IPv4 complet pour une MTU donnée et appelle emit pour chaque morceau.
 * Renvoie le nombre de fragments émis (1 si aucun découpage) ou une erreur FRAG_E*. */
int ip4_fragment(const uint8_t *pkt, size_t len, size_t mtu, frag_emit_fn emit, void *ctx);
const char *frag_strerror(int err);

/* ---- réassemblage ---- */

#define REASM_SLOTS 4
#define REASM_DEFAULT_TIMEOUT VT_SEC(30)

typedef struct {
    int used;
    ip4_t src;
    ip4_t dst;
    uint16_t id;
    uint8_t proto;
    uint8_t *data;   /* 65535 octets */
    uint8_t *have;   /* un bit par bloc de 8 octets */
    size_t total;    /* longueur des données, 0 tant que le dernier fragment manque */
    uint8_t hdr[60]; /* en-tête du premier fragment */
    size_t hlen;
    int have_first;
    unsigned nfrags;
    vtime_t deadline;
} reasm_slot_t;

typedef struct {
    reasm_slot_t slots[REASM_SLOTS];
    vtime_t timeout;
    unsigned completed;
    unsigned timeouts;
    unsigned evicted;
    unsigned overlaps;
    unsigned errors;
} reasm_t;

enum {
    REASM_PENDING = 0,
    REASM_DONE = 1,
    REASM_EINVAL = -1,
    REASM_ETOOBIG = -2,
    REASM_ECONFLICT = -3,
    REASM_ESPACE = -4
};

/* Appelé à l'expiration ; first/len : en-tête IP + 8 premiers octets si le premier fragment est arrivé,
 * sinon first == NULL. */
typedef void (*reasm_timeout_fn)(void *ctx, ip4_t src, ip4_t dst, uint16_t id, const uint8_t *first,
                                 size_t len);

void reasm_init(reasm_t *r, vtime_t timeout);
void reasm_free(reasm_t *r);
/* Ajoute un fragment ; quand le datagramme est complet, l'écrit dans out et renvoie REASM_DONE. */
int reasm_input(reasm_t *r, const uint8_t *pkt, size_t len, vtime_t now, uint8_t *out, size_t outcap,
                size_t *outlen);
int reasm_expire(reasm_t *r, vtime_t now, reasm_timeout_fn cb, void *ctx);
vtime_t reasm_next_deadline(const reasm_t *r);
int reasm_pending(const reasm_t *r);
const char *reasm_strerror(int err);

#endif
