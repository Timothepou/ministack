#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void oom(void)
{
    fputs("fatal: out of memory\n", stderr);
    exit(70);
}

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        oom();
    return p;
}

void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size ? size : 1);
    if (!p)
        oom();
    return p;
}

void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q)
        oom();
    return q;
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = xmalloc(n);
    memcpy(d, s, n);
    return d;
}

char *str_trim(char *s)
{
    char *end;
    while (*s && isspace((unsigned char)*s))
        s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        end--;
    *end = '\0';
    return s;
}

int str_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

int str_startswith(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

size_t str_copy(char *dst, const char *src, size_t cap)
{
    size_t n = strlen(src);
    if (cap) {
        size_t k = n < cap - 1 ? n : cap - 1;
        memcpy(dst, src, k);
        dst[k] = '\0';
    }
    return n;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int parse_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0;
    int base = 10;
    int digits = 0;

    if (!s || !*s)
        return -1;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    }
    for (; *s; s++) {
        int d = hexval((unsigned char)*s);
        if (d < 0 || d >= base)
            return -1;
        v = v * (uint64_t)base + (uint64_t)d;
        if (v > 0xffffffffULL)
            return -1;
        digits++;
    }
    if (!digits)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

int parse_long(const char *s, long *out, long min, long max)
{
    char *end;
    long v;

    if (!s || !*s)
        return -1;
    errno = 0;
    v = strtol(s, &end, 0);
    if (errno || *end || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

int parse_time(const char *s, uint64_t *us)
{
    uint64_t sec = 0, frac = 0;
    int nd = 0, nf = 0;

    if (!s || !*s)
        return -1;
    while (*s >= '0' && *s <= '9') {
        sec = sec * 10 + (uint64_t)(*s - '0');
        if (sec > 4000000000ULL)
            return -1;
        s++;
        nd++;
    }
    if (*s == '.') {
        s++;
        while (*s >= '0' && *s <= '9') {
            if (nf == 6)
                return -1;
            frac = frac * 10 + (uint64_t)(*s - '0');
            s++;
            nf++;
        }
        if (!nf)
            return -1;
    }
    if (*s || !nd)
        return -1;
    while (nf++ < 6)
        frac *= 10;
    *us = sec * 1000000ULL + frac;
    return 0;
}

void format_time(uint64_t us, char *out, size_t cap)
{
    snprintf(out, cap, "%llu.%06llu", (unsigned long long)(us / 1000000ULL),
             (unsigned long long)(us % 1000000ULL));
}

int read_file(const char *path, char **out, size_t *len)
{
    FILE *f;
    char *data = NULL;
    size_t n = 0, cap = 0;
    int is_stdin = strcmp(path, "-") == 0;

    f = is_stdin ? stdin : fopen(path, "rb");
    if (!f)
        return -1;
    for (;;) {
        size_t got;
        if (cap - n < 4096) {
            cap = cap ? cap * 2 : 8192;
            data = xrealloc(data, cap + 1);
        }
        got = fread(data + n, 1, cap - n, f);
        n += got;
        if (got == 0)
            break;
    }
    if (ferror(f)) {
        int e = errno;
        if (!is_stdin)
            fclose(f);
        free(data);
        errno = e ? e : EIO;
        return -1;
    }
    if (!is_stdin)
        fclose(f);
    if (!data)
        data = xmalloc(1);
    data[n] = '\0';
    *out = data;
    *len = n;
    return 0;
}
