#include "buf.h"

#include <stdlib.h>
#include <string.h>

#include "util.h"

uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void rb_init(rbuf_t *b, const uint8_t *p, size_t len)
{
    b->p = p;
    b->len = len;
    b->pos = 0;
    b->err = 0;
}

size_t rb_left(const rbuf_t *b)
{
    return b->err ? 0 : b->len - b->pos;
}

static int rb_need(rbuf_t *b, size_t n)
{
    if (b->err || b->len - b->pos < n) {
        b->err = 1;
        return 0;
    }
    return 1;
}

uint8_t rb_u8(rbuf_t *b)
{
    if (!rb_need(b, 1))
        return 0;
    return b->p[b->pos++];
}

uint16_t rb_be16(rbuf_t *b)
{
    uint16_t v;
    if (!rb_need(b, 2))
        return 0;
    v = get_be16(b->p + b->pos);
    b->pos += 2;
    return v;
}

uint32_t rb_be32(rbuf_t *b)
{
    uint32_t v;
    if (!rb_need(b, 4))
        return 0;
    v = get_be32(b->p + b->pos);
    b->pos += 4;
    return v;
}

uint16_t rb_le16(rbuf_t *b)
{
    uint16_t v;
    if (!rb_need(b, 2))
        return 0;
    v = get_le16(b->p + b->pos);
    b->pos += 2;
    return v;
}

uint32_t rb_le32(rbuf_t *b)
{
    uint32_t v;
    if (!rb_need(b, 4))
        return 0;
    v = get_le32(b->p + b->pos);
    b->pos += 4;
    return v;
}

const uint8_t *rb_take(rbuf_t *b, size_t n)
{
    const uint8_t *p;
    if (!rb_need(b, n))
        return NULL;
    p = b->p + b->pos;
    b->pos += n;
    return p;
}

int rb_skip(rbuf_t *b, size_t n)
{
    if (!rb_need(b, n))
        return -1;
    b->pos += n;
    return 0;
}

void wb_init(wbuf_t *b, uint8_t *p, size_t cap)
{
    b->p = p;
    b->cap = cap;
    b->len = 0;
    b->err = 0;
}

uint8_t *wb_reserve(wbuf_t *b, size_t n)
{
    uint8_t *p;
    if (b->err || b->cap - b->len < n) {
        b->err = 1;
        return NULL;
    }
    p = b->p + b->len;
    b->len += n;
    return p;
}

void wb_u8(wbuf_t *b, uint8_t v)
{
    uint8_t *p = wb_reserve(b, 1);
    if (p)
        *p = v;
}

void wb_be16(wbuf_t *b, uint16_t v)
{
    uint8_t *p = wb_reserve(b, 2);
    if (p)
        put_be16(p, v);
}

void wb_be32(wbuf_t *b, uint32_t v)
{
    uint8_t *p = wb_reserve(b, 4);
    if (p)
        put_be32(p, v);
}

void wb_le16(wbuf_t *b, uint16_t v)
{
    uint8_t *p = wb_reserve(b, 2);
    if (p)
        put_le16(p, v);
}

void wb_le32(wbuf_t *b, uint32_t v)
{
    uint8_t *p = wb_reserve(b, 4);
    if (p)
        put_le32(p, v);
}

void wb_bytes(wbuf_t *b, const void *src, size_t n)
{
    uint8_t *p = wb_reserve(b, n);
    if (p && n)
        memcpy(p, src, n);
}

void wb_zero(wbuf_t *b, size_t n)
{
    uint8_t *p = wb_reserve(b, n);
    if (p && n)
        memset(p, 0, n);
}

void bytes_init(bytes_t *v)
{
    v->data = NULL;
    v->len = 0;
    v->cap = 0;
}

void bytes_free(bytes_t *v)
{
    free(v->data);
    bytes_init(v);
}

void bytes_clear(bytes_t *v)
{
    v->len = 0;
}

static void bytes_grow(bytes_t *v, size_t extra)
{
    size_t need = v->len + extra;
    if (need <= v->cap)
        return;
    while (v->cap < need)
        v->cap = v->cap ? v->cap * 2 : 64;
    v->data = xrealloc(v->data, v->cap);
}

void bytes_push(bytes_t *v, uint8_t b)
{
    bytes_grow(v, 1);
    v->data[v->len++] = b;
}

void bytes_append(bytes_t *v, const void *src, size_t n)
{
    if (!n)
        return;
    bytes_grow(v, n);
    memcpy(v->data + v->len, src, n);
    v->len += n;
}

void bytes_consume(bytes_t *v, size_t n)
{
    if (n >= v->len) {
        v->len = 0;
        return;
    }
    memmove(v->data, v->data + n, v->len - n);
    v->len -= n;
}
