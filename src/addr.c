#include "addr.h"

#include <stdio.h>
#include <string.h>

const mac_t MAC_BROADCAST = {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
const mac_t MAC_ZERO = {{0, 0, 0, 0, 0, 0}};

static int hexdig(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int mac_parse(const char *s, mac_t *out)
{
    mac_t m;
    int i;
    char sep = 0;

    for (i = 0; i < 6; i++) {
        int hi = hexdig(s[0]);
        int lo = hi < 0 ? -1 : hexdig(s[1]);
        if (hi < 0 || lo < 0)
            return -1;
        m.b[i] = (uint8_t)(hi * 16 + lo);
        s += 2;
        if (i < 5) {
            if (*s != ':' && *s != '-')
                return -1;
            if (sep && *s != sep)
                return -1;
            sep = *s++;
        }
    }
    if (*s)
        return -1;
    *out = m;
    return 0;
}

void mac_format(const mac_t *m, char out[MAC_STRLEN])
{
    snprintf(out, MAC_STRLEN, "%02x:%02x:%02x:%02x:%02x:%02x", m->b[0], m->b[1], m->b[2], m->b[3],
             m->b[4], m->b[5]);
}

int mac_eq(const mac_t *a, const mac_t *b)
{
    return memcmp(a->b, b->b, 6) == 0;
}

int mac_is_broadcast(const mac_t *m)
{
    return mac_eq(m, &MAC_BROADCAST);
}

int mac_is_multicast(const mac_t *m)
{
    return (m->b[0] & 1) != 0;
}

int ip4_aton(const char *s, ip4_t *out)
{
    ip4_t a = 0;
    int part;

    for (part = 0; part < 4; part++) {
        unsigned v = 0;
        int nd = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (unsigned)(*s - '0');
            if (++nd > 3 || v > 255)
                return -1;
            s++;
        }
        if (!nd)
            return -1;
        a = (a << 8) | v;
        if (part < 3) {
            if (*s != '.')
                return -1;
            s++;
        }
    }
    if (*s)
        return -1;
    *out = a;
    return 0;
}

void ip4_format(ip4_t a, char out[IP4_STRLEN])
{
    snprintf(out, IP4_STRLEN, "%u.%u.%u.%u", (a >> 24) & 255, (a >> 16) & 255, (a >> 8) & 255, a & 255);
}

const char *ip4_ntoa(ip4_t a)
{
    static char buf[IP4_STRLEN];
    ip4_format(a, buf);
    return buf;
}

int cidr_parse(const char *s, ip4_t *addr, int *len)
{
    char tmp[32];
    const char *slash = strchr(s, '/');
    size_t n = slash ? (size_t)(slash - s) : strlen(s);
    int l = 32;

    if (n >= sizeof tmp)
        return -1;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    if (ip4_aton(tmp, addr) != 0)
        return -1;
    if (slash) {
        const char *p = slash + 1;
        int nd = 0;
        l = 0;
        while (*p >= '0' && *p <= '9') {
            l = l * 10 + (*p - '0');
            if (++nd > 2)
                return -1;
            p++;
        }
        if (!nd || *p || l > 32)
            return -1;
    }
    *len = l;
    return 0;
}

ip4_t ip4_netmask(int len)
{
    if (len <= 0)
        return 0;
    if (len >= 32)
        return 0xffffffffu;
    return ~((1u << (32 - len)) - 1u);
}

int ip4_in_prefix(ip4_t a, ip4_t net, int len)
{
    ip4_t m = ip4_netmask(len);
    return (a & m) == (net & m);
}

int ip4_mask_len(ip4_t mask)
{
    int len = 0;
    while (len < 32 && (mask & (0x80000000u >> len)))
        len++;
    if (len < 32 && (mask << len) != 0)
        return -1;
    return len;
}

const char *ip4_kind(ip4_t a)
{
    if (a == 0)
        return "zero";
    if (a == IP4_BROADCAST)
        return "broadcast";
    if ((a >> 24) == 127)
        return "loopback";
    if ((a >> 28) == 0xe)
        return "multicast";
    return "unicast";
}
