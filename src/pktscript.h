#ifndef PKTSCRIPT_H
#define PKTSCRIPT_H

#include <stddef.h>
#include <stdint.h>

/* Langage texte de description de paquets (voir docs/FORMATS.md).
 * Chaque ligne produit au plus une trame Ethernet horodatée. */

typedef int (*pkt_emit_fn)(void *ctx, uint64_t ts_us, const uint8_t *frame, size_t len, size_t caplen);

/* Renvoie le nombre de trames produites, ou -1 (err : "fichier:ligne:colonne: message"). */
int pktscript_run(const char *text, const char *fname, pkt_emit_fn emit, void *ctx, char *err, size_t errcap);

/* Décode une valeur de données : "texte", hex:..., fill:N, zero:N. Renvoie la longueur ou -1. */
long pktscript_data(const char *v, uint8_t *out, size_t cap);

#endif
