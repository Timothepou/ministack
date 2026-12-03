#include "frag.h"

#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "cksum.h"
#include "ipv4.h"
#include "util.h"

/* Options à recopier dans les fragments suivants (bit "copied"). */
static size_t copied_options(const uint8_t *opts, size_t len, uint8_t *out)
{
    size_t i = 0, n = 0;
    while (i < len) {
        uint8_t type = opts[i];
        uint8_t olen;
        if (type == 0)
            break;
        if (type == 1) {
            i++;
            continue;
        }
        if (i + 1 >= len)
            break;
        olen = opts[i + 1];
        if (olen < 2 || i + olen > len)
            break;
        if (type & 0x80) {
            memcpy(out + n, opts + i, olen);
            n += olen;
        }
        i += olen;
    }
    while (n & 3)
        out[n++] = 0;
    return n;
}

int ip4_fragment(const uint8_t *pkt, size_t len, size_t mtu, frag_emit_fn emit, void *ctx)
{
    ip4_hdr_t h;
    size_t hlen, data_len, off, first_chunk, other_chunk, base_off;
    const uint8_t *data;
    uint8_t later_opts[40];
    size_t later_opt_len;
    uint8_t frag[IP4_MAX_LEN];
    int count = 0;
    int orig_mf;

    if (ip4_parse(pkt, len, &h, 0) != IP4_OK)
        return FRAG_EINVAL;
    hlen = (size_t)h.ihl * 4;
    if (h.total_len <= mtu) {
        if (emit(ctx, pkt, h.total_len) != 0)
            return FRAG_EEMIT;
        return 1;
    }
    if (h.frag & IP4_DF)
        return FRAG_EDF;
    later_opt_len = copied_options(h.opts, h.opt_len, later_opts);
    if (mtu < hlen + 8 || mtu < IP4_HLEN + later_opt_len + 8)
        return FRAG_EMTU;
    first_chunk = (mtu - hlen) & ~(size_t)7;
    other_chunk = (mtu - IP4_HLEN - later_opt_len) & ~(size_t)7;
    data = pkt + hlen;
    data_len = h.total_len - hlen;
    base_off = ip4_frag_offset(&h);
    orig_mf = (h.frag & IP4_MF) != 0;

    for (off = 0; off < data_len;) {
        size_t chunk = off == 0 ? first_chunk : other_chunk;
        int last = off + chunk >= data_len;
        ip4_hdr_t fh = h;
        size_t fhl;

        if (last)
            chunk = data_len - off;
        if (off != 0) {
            memcpy(fh.opts, later_opts, later_opt_len);
            fh.opt_len = later_opt_len;
        }
        fh.frag = (uint16_t)((h.frag & (IP4_DF | IP4_RF)) | (((base_off + off) / 8) & IP4_OFFMASK));
        if (!last || orig_mf)
            fh.frag |= IP4_MF;
        fh.total_len = (uint16_t)(ip4_hlen(&fh) + chunk);
        fhl = ip4_build_hdr(frag, sizeof frag, &fh);
        memcpy(frag + fhl, data + off, chunk);
        if (emit(ctx, frag, fhl + chunk) != 0)
            return FRAG_EEMIT;
        count++;
        off += chunk;
    }
    return count;
}

const char *frag_strerror(int err)
{
    switch (err) {
    case FRAG_EDF:
        return "fragmentation needed and DF set";
    case FRAG_EMTU:
        return "MTU too small";
    case FRAG_EINVAL:
        return "invalid IPv4 datagram";
    case FRAG_EEMIT:
        return "output error";
    default:
        return "unknown error";
    }
}

/* ---- réassemblage ---- */

#define BLOCKS (IP4_MAX_LEN / 8 + 1)

void reasm_init(reasm_t *r, vtime_t timeout)
{
    memset(r, 0, sizeof *r);
    r->timeout = timeout;
}

static void slot_release(reasm_slot_t *s)
{
    free(s->data);
    free(s->have);
    memset(s, 0, sizeof *s);
}

void reasm_free(reasm_t *r)
{
    int i;
    for (i = 0; i < REASM_SLOTS; i++)
        slot_release(&r->slots[i]);
}

static int bit_get(const uint8_t *map, size_t i)
{
    return (map[i / 8] >> (i % 8)) & 1;
}

static void bit_set(uint8_t *map, size_t i)
{
    map[i / 8] = (uint8_t)(map[i / 8] | (1u << (i % 8)));
}

static reasm_slot_t *slot_find(reasm_t *r, const ip4_hdr_t *h)
{
    int i;
    for (i = 0; i < REASM_SLOTS; i++) {
        reasm_slot_t *s = &r->slots[i];
        if (s->used && s->src == h->src && s->dst == h->dst && s->id == h->id && s->proto == h->proto)
            return s;
    }
    return NULL;
}

static reasm_slot_t *slot_alloc(reasm_t *r, const ip4_hdr_t *h, vtime_t now)
{
    reasm_slot_t *s = NULL;
    int i;

    for (i = 0; i < REASM_SLOTS; i++) {
        if (!r->slots[i].used) {
            s = &r->slots[i];
            break;
        }
    }
    if (!s) {
        s = &r->slots[0];
        for (i = 1; i < REASM_SLOTS; i++)
            if (r->slots[i].deadline < s->deadline)
                s = &r->slots[i];
        slot_release(s);
        r->evicted++;
    }
    s->used = 1;
    s->src = h->src;
    s->dst = h->dst;
    s->id = h->id;
    s->proto = h->proto;
    s->data = xcalloc(IP4_MAX_LEN, 1);
    s->have = xcalloc(BLOCKS / 8 + 1, 1);
    s->deadline = now + r->timeout;
    return s;
}

static int slot_complete(const reasm_slot_t *s)
{
    size_t i, nblocks;
    if (!s->total || !s->have_first)
        return 0;
    nblocks = (s->total + 7) / 8;
    for (i = 0; i < nblocks; i++)
        if (!bit_get(s->have, i))
            return 0;
    return 1;
}

int reasm_input(reasm_t *r, const uint8_t *pkt, size_t len, vtime_t now, uint8_t *out, size_t outcap,
                size_t *outlen)
{
    ip4_hdr_t h;
    reasm_slot_t *s;
    size_t hlen, off, dlen, b, first_block, end_block;
    int overlap = 0;

    if (ip4_parse(pkt, len, &h, 0) != IP4_OK) {
        r->errors++;
        return REASM_EINVAL;
    }
    hlen = (size_t)h.ihl * 4;
    off = ip4_frag_offset(&h);
    dlen = h.total_len - hlen;
    if ((h.frag & IP4_MF) && (dlen == 0 || dlen % 8 != 0)) {
        r->errors++;
        return REASM_EINVAL;
    }
    if (off + dlen + hlen > IP4_MAX_LEN) {
        r->errors++;
        return REASM_ETOOBIG;
    }
    s = slot_find(r, &h);
    if (!s)
        s = slot_alloc(r, &h, now);
    if (!(h.frag & IP4_MF)) {
        size_t total = off + dlen;
        if (s->total && s->total != total) {
            slot_release(s);
            r->errors++;
            return REASM_ECONFLICT;
        }
        s->total = total;
    }
    if (off == 0) {
        memcpy(s->hdr, pkt, hlen);
        s->hlen = hlen;
        s->have_first = 1;
    }
    memcpy(s->data + off, pkt + hlen, dlen);
    first_block = off / 8;
    end_block = (off + dlen + 7) / 8;
    for (b = first_block; b < end_block; b++) {
        if (bit_get(s->have, b))
            overlap = 1;
        bit_set(s->have, b);
    }
    if (overlap)
        r->overlaps++;
    s->nfrags++;

    if (!slot_complete(s))
        return REASM_PENDING;
    if (s->hlen + s->total > outcap) {
        slot_release(s);
        r->errors++;
        return REASM_ESPACE;
    }
    memcpy(out, s->hdr, s->hlen);
    memcpy(out + s->hlen, s->data, s->total);
    put_be16(out + 2, (uint16_t)(s->hlen + s->total));
    put_be16(out + 6, (uint16_t)(get_be16(out + 6) & IP4_DF));
    put_be16(out + 10, 0);
    put_be16(out + 10, cksum(out, s->hlen));
    *outlen = s->hlen + s->total;
    slot_release(s);
    r->completed++;
    return REASM_DONE;
}

int reasm_expire(reasm_t *r, vtime_t now, reasm_timeout_fn cb, void *ctx)
{
    int i, n = 0;
    for (i = 0; i < REASM_SLOTS; i++) {
        reasm_slot_t *s = &r->slots[i];
        if (!s->used || s->deadline > now)
            continue;
        if (cb) {
            if (s->have_first) {
                uint8_t first[68];
                memcpy(first, s->hdr, s->hlen);
                memcpy(first + s->hlen, s->data, 8);
                cb(ctx, s->src, s->dst, s->id, first, s->hlen + 8);
            } else {
                cb(ctx, s->src, s->dst, s->id, NULL, 0);
            }
        }
        slot_release(s);
        r->timeouts++;
        n++;
    }
    return n;
}

vtime_t reasm_next_deadline(const reasm_t *r)
{
    vtime_t t = VT_NEVER;
    int i;
    for (i = 0; i < REASM_SLOTS; i++)
        if (r->slots[i].used && r->slots[i].deadline < t)
            t = r->slots[i].deadline;
    return t;
}

int reasm_pending(const reasm_t *r)
{
    int i, n = 0;
    for (i = 0; i < REASM_SLOTS; i++)
        n += r->slots[i].used;
    return n;
}

const char *reasm_strerror(int err)
{
    switch (err) {
    case REASM_PENDING:
        return "pending";
    case REASM_DONE:
        return "complete";
    case REASM_EINVAL:
        return "invalid fragment";
    case REASM_ETOOBIG:
        return "reassembled datagram too large";
    case REASM_ECONFLICT:
        return "conflicting last fragment";
    case REASM_ESPACE:
        return "output buffer too small";
    default:
        return "unknown error";
    }
}
