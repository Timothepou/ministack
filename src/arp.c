#include "arp.h"

#include <string.h>

#include "buf.h"
#include "util.h"

int arp_parse(const uint8_t *p, size_t len, arp_pkt_t *a)
{
    rbuf_t b;

    rb_init(&b, p, len);
    a->htype = rb_be16(&b);
    a->ptype = rb_be16(&b);
    a->hlen = rb_u8(&b);
    a->plen = rb_u8(&b);
    a->op = rb_be16(&b);
    if (b.err)
        return ARP_ESHORT;
    if (a->htype != 1 || a->ptype != 0x0800 || a->hlen != 6 || a->plen != 4)
        return ARP_EFORMAT;
    if (rb_left(&b) < 20)
        return ARP_ESHORT;
    memcpy(a->sha.b, rb_take(&b, 6), 6);
    a->spa = rb_be32(&b);
    memcpy(a->tha.b, rb_take(&b, 6), 6);
    a->tpa = rb_be32(&b);
    return ARP_OK;
}

size_t arp_build(uint8_t *out, size_t cap, const arp_pkt_t *a)
{
    wbuf_t b;

    wb_init(&b, out, cap);
    wb_be16(&b, a->htype);
    wb_be16(&b, a->ptype);
    wb_u8(&b, a->hlen);
    wb_u8(&b, a->plen);
    wb_be16(&b, a->op);
    wb_bytes(&b, a->sha.b, 6);
    wb_be32(&b, a->spa);
    wb_bytes(&b, a->tha.b, 6);
    wb_be32(&b, a->tpa);
    return b.err ? 0 : b.len;
}

void arp_make(arp_pkt_t *a, uint16_t op, const mac_t *sha, ip4_t spa, const mac_t *tha, ip4_t tpa)
{
    a->htype = 1;
    a->ptype = 0x0800;
    a->hlen = 6;
    a->plen = 4;
    a->op = op;
    a->sha = *sha;
    a->spa = spa;
    a->tha = *tha;
    a->tpa = tpa;
}

void arp_describe(const arp_pkt_t *a, char *out, size_t cap)
{
    char sip[IP4_STRLEN], tip[IP4_STRLEN], smac[MAC_STRLEN];

    ip4_format(a->spa, sip);
    ip4_format(a->tpa, tip);
    mac_format(&a->sha, smac);
    if (a->op == ARP_OP_REQUEST) {
        if (a->spa == a->tpa)
            snprintf(out, cap, "gratuitous %s is-at %s", sip, smac);
        else if (a->spa == 0)
            snprintf(out, cap, "probe who-has %s", tip);
        else
            snprintf(out, cap, "who-has %s tell %s", tip, sip);
    } else if (a->op == ARP_OP_REPLY) {
        snprintf(out, cap, "%s is-at %s", sip, smac);
    } else {
        snprintf(out, cap, "op %u", a->op);
    }
}

/* ---- cache ---- */

static arp_entry_t g_cache[ARP_CACHE_SIZE];
static vtime_t g_timeout = VT_SEC(60);

void arp_cache_reset(void)
{
    memset(g_cache, 0, sizeof g_cache);
    g_timeout = VT_SEC(60);
}

void arp_cache_set_timeout(vtime_t t)
{
    g_timeout = t;
}

vtime_t arp_cache_timeout(void)
{
    return g_timeout;
}

static int expired(const arp_entry_t *e, vtime_t now)
{
    return !e->is_static && now - e->updated >= g_timeout;
}

static arp_entry_t *find(ip4_t ip)
{
    int i;
    for (i = 0; i < ARP_CACHE_SIZE; i++)
        if (g_cache[i].valid && g_cache[i].ip == ip)
            return &g_cache[i];
    return NULL;
}

int arp_cache_lookup(ip4_t ip, mac_t *out, vtime_t now)
{
    arp_entry_t *e = find(ip);
    if (!e)
        return 0;
    if (expired(e, now)) {
        e->valid = 0;
        return 0;
    }
    e->used = now;
    if (out)
        *out = e->mac;
    return 1;
}

static arp_entry_t *alloc_slot(void)
{
    arp_entry_t *victim = NULL;
    int i;

    for (i = 0; i < ARP_CACHE_SIZE; i++)
        if (!g_cache[i].valid)
            return &g_cache[i];
    for (i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_cache[i].is_static)
            continue;
        if (!victim || g_cache[i].used < victim->used)
            victim = &g_cache[i];
    }
    return victim;
}

int arp_cache_update(ip4_t ip, const mac_t *mac, vtime_t now, int only_existing)
{
    arp_entry_t *e = find(ip);

    if (e) {
        if (e->is_static)
            return 1;
        e->mac = *mac;
        e->updated = now;
        return 1;
    }
    if (only_existing)
        return -1;
    e = alloc_slot();
    if (!e)
        return -1;
    e->ip = ip;
    e->mac = *mac;
    e->updated = now;
    e->used = now;
    e->valid = 1;
    e->is_static = 0;
    return 0;
}

int arp_cache_add_static(ip4_t ip, const mac_t *mac)
{
    arp_entry_t *e = find(ip);
    if (!e)
        e = alloc_slot();
    if (!e)
        return -1;
    e->ip = ip;
    e->mac = *mac;
    e->updated = 0;
    e->used = 0;
    e->valid = 1;
    e->is_static = 1;
    return 0;
}

int arp_cache_remove(ip4_t ip)
{
    arp_entry_t *e = find(ip);
    if (!e)
        return -1;
    e->valid = 0;
    return 0;
}

int arp_cache_expire(vtime_t now)
{
    int i, n = 0;
    for (i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_cache[i].valid && expired(&g_cache[i], now)) {
            g_cache[i].valid = 0;
            n++;
        }
    }
    return n;
}

int arp_cache_count(void)
{
    int i, n = 0;
    for (i = 0; i < ARP_CACHE_SIZE; i++)
        n += g_cache[i].valid;
    return n;
}

const arp_entry_t *arp_cache_slot(int i)
{
    if (i < 0 || i >= ARP_CACHE_SIZE)
        return NULL;
    return &g_cache[i];
}

void arp_cache_dump(FILE *f, vtime_t now)
{
    int i;
    for (i = 0; i < ARP_CACHE_SIZE; i++) {
        const arp_entry_t *e = &g_cache[i];
        char ip[IP4_STRLEN], mac[MAC_STRLEN];
        if (!e->valid)
            continue;
        ip4_format(e->ip, ip);
        mac_format(&e->mac, mac);
        if (e->is_static)
            fprintf(f, "  %-15s %s static\n", ip, mac);
        else
            fprintf(f, "  %-15s %s age %llus%s\n", ip, mac,
                    (unsigned long long)((now - e->updated) / 1000000ULL), expired(e, now) ? " (expired)" : "");
    }
}
