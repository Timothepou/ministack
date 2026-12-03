#ifndef BUF_H
#define BUF_H

#include <stddef.h>
#include <stdint.h>

/* Accès big-endian / little-endian sur des octets bruts. */
uint16_t get_be16(const uint8_t *p);
uint32_t get_be32(const uint8_t *p);
uint16_t get_le16(const uint8_t *p);
uint32_t get_le32(const uint8_t *p);
void put_be16(uint8_t *p, uint16_t v);
void put_be32(uint8_t *p, uint32_t v);
void put_le16(uint8_t *p, uint16_t v);
void put_le32(uint8_t *p, uint32_t v);

/* Curseur de lecture : toute lecture hors limites positionne err et renvoie 0. */
typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
    int err;
} rbuf_t;

void rb_init(rbuf_t *b, const uint8_t *p, size_t len);
size_t rb_left(const rbuf_t *b);
uint8_t rb_u8(rbuf_t *b);
uint16_t rb_be16(rbuf_t *b);
uint32_t rb_be32(rbuf_t *b);
uint16_t rb_le16(rbuf_t *b);
uint32_t rb_le32(rbuf_t *b);
const uint8_t *rb_take(rbuf_t *b, size_t n);
int rb_skip(rbuf_t *b, size_t n);

/* Curseur d'écriture dans un tampon de capacité fixe. */
typedef struct {
    uint8_t *p;
    size_t cap;
    size_t len;
    int err;
} wbuf_t;

void wb_init(wbuf_t *b, uint8_t *p, size_t cap);
void wb_u8(wbuf_t *b, uint8_t v);
void wb_be16(wbuf_t *b, uint16_t v);
void wb_be32(wbuf_t *b, uint32_t v);
void wb_le16(wbuf_t *b, uint16_t v);
void wb_le32(wbuf_t *b, uint32_t v);
void wb_bytes(wbuf_t *b, const void *src, size_t n);
void wb_zero(wbuf_t *b, size_t n);
/* Réserve n octets et renvoie leur adresse (NULL si débordement). */
uint8_t *wb_reserve(wbuf_t *b, size_t n);

/* Vecteur d'octets extensible. */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} bytes_t;

void bytes_init(bytes_t *v);
void bytes_free(bytes_t *v);
void bytes_clear(bytes_t *v);
void bytes_push(bytes_t *v, uint8_t b);
void bytes_append(bytes_t *v, const void *src, size_t n);
/* Retire n octets en tête. */
void bytes_consume(bytes_t *v, size_t n);

#endif
