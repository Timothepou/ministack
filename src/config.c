#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void config_init(config_t *c)
{
    memset(c, 0, sizeof *c);
}

static int valid_name(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && *s != '_' && *s != '-' && *s != '.')
            return 0;
    return 1;
}

/* Retire les guillemets d'une valeur "..." en interprétant \" \\ \n \t. */
static int unquote(char *v)
{
    char *r = v + 1, *w = v;
    size_t n = strlen(v);
    if (n < 2 || v[n - 1] != '"')
        return -1;
    v[n - 1] = '\0';
    while (*r) {
        if (*r == '\\') {
            r++;
            switch (*r) {
            case 'n':
                *w++ = '\n';
                break;
            case 't':
                *w++ = '\t';
                break;
            case '"':
            case '\\':
                *w++ = *r;
                break;
            default:
                return -1;
            }
            r++;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
    return 0;
}

int config_parse(config_t *c, const char *text, char *err, size_t errcap)
{
    char section[CFG_NAME_LEN] = "";
    const char *p = text;
    int lineno = 0;

    while (*p) {
        char line[512];
        const char *eol = strchr(p, '\n');
        size_t n = eol ? (size_t)(eol - p) : strlen(p);
        char *s, *eq, *key, *val;

        lineno++;
        if (n >= sizeof line) {
            snprintf(err, errcap, "line %d: line too long", lineno);
            return -1;
        }
        memcpy(line, p, n);
        line[n] = '\0';
        p += n + (eol ? 1 : 0);
        s = str_trim(line);
        if (!*s || *s == '#' || *s == ';')
            continue;
        if (*s == '[') {
            char *close = strchr(s, ']');
            if (!close || close[1] != '\0') {
                snprintf(err, errcap, "line %d: bad section header", lineno);
                return -1;
            }
            *close = '\0';
            s = str_trim(s + 1);
            if (!valid_name(s)) {
                snprintf(err, errcap, "line %d: bad section name", lineno);
                return -1;
            }
            strncpy(section, s, sizeof section);
            continue;
        }
        eq = strchr(s, '=');
        if (!eq) {
            snprintf(err, errcap, "line %d: expected 'key = value'", lineno);
            return -1;
        }
        *eq = '\0';
        key = str_trim(s);
        val = str_trim(eq + 1);
        if (!section[0]) {
            snprintf(err, errcap, "line %d: key outside of any section", lineno);
            return -1;
        }
        if (!valid_name(key)) {
            snprintf(err, errcap, "line %d: bad key", lineno);
            return -1;
        }
        if (*val == '"') {
            if (unquote(val) != 0) {
                snprintf(err, errcap, "line %d: bad quoted value", lineno);
                return -1;
            }
        } else {
            char *hash = strchr(val, '#');
            if (hash) {
                *hash = '\0';
                val = str_trim(val);
            }
        }
        if (strlen(val) >= CFG_VALUE_LEN) {
            snprintf(err, errcap, "line %d: value too long", lineno);
            return -1;
        }
        if (c->n >= CFG_MAX_ENTRIES) {
            snprintf(err, errcap, "line %d: too many entries", lineno);
            return -1;
        }
        strncpy(c->e[c->n].section, section, CFG_NAME_LEN);
        strncpy(c->e[c->n].key, key, CFG_NAME_LEN);
        strcpy(c->e[c->n].value, val);
        c->e[c->n].line = lineno;
        c->e[c->n].used = 0;
        c->n++;
    }
    return 0;
}

int config_load(config_t *c, const char *path, char *err, size_t errcap)
{
    char *text;
    size_t len;
    int rc;

    if (read_file(path, &text, &len) != 0) {
        snprintf(err, errcap, "cannot read '%s': %s", path, strerror(errno));
        return -1;
    }
    if (strlen(text) != len) {
        snprintf(err, errcap, "'%s': embedded NUL byte", path);
        free(text);
        return -1;
    }
    rc = config_parse(c, text, err, errcap);
    free(text);
    return rc;
}

static int match(const cfg_entry_t *e, const char *section, const char *key)
{
    return strcmp(e->section, section) == 0 && strcmp(e->key, key) == 0;
}

const char *config_get(const config_t *c, const char *section, const char *key)
{
    int i;
    const char *v = NULL;
    /* la dernière occurrence l'emporte */
    for (i = 0; i < c->n; i++)
        if (match(&c->e[i], section, key))
            v = c->e[i].value;
    return v;
}

int config_get_int(const config_t *c, const char *section, const char *key, int def)
{
    const char *v = config_get(c, section, key);
    if (!v || !*v)
        return def;
    return atoi(v);
}

int config_get_bool(const config_t *c, const char *section, const char *key, int def)
{
    const char *v = config_get(c, section, key);
    if (!v)
        return def;
    if (str_ieq(v, "on") || str_ieq(v, "yes") || str_ieq(v, "true") || strcmp(v, "1") == 0)
        return 1;
    if (str_ieq(v, "off") || str_ieq(v, "no") || str_ieq(v, "false") || strcmp(v, "0") == 0)
        return 0;
    return def;
}

const cfg_entry_t *config_next(const config_t *c, const char *section, const char *key, int *iter)
{
    while (*iter < c->n) {
        const cfg_entry_t *e = &c->e[(*iter)++];
        if (match(e, section, key))
            return e;
    }
    return NULL;
}

void config_mark(config_t *c, const char *section, const char *key)
{
    int i;
    for (i = 0; i < c->n; i++)
        if (match(&c->e[i], section, key))
            c->e[i].used = 1;
}

const cfg_entry_t *config_first_unused(const config_t *c)
{
    int i;
    for (i = 0; i < c->n; i++)
        if (!c->e[i].used)
            return &c->e[i];
    return NULL;
}
