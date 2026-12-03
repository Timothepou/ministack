#include "opt.h"

#include <string.h>

void opt_init(opt_t *o, int argc, char **argv)
{
    o->argc = argc;
    o->argv = argv;
    o->ind = 1;
    o->arg = NULL;
    o->opt = 0;
    o->next = NULL;
}

int opt_next(opt_t *o, const char *spec)
{
    const char *p;
    int c;

    o->arg = NULL;
    if (!o->next || !*o->next) {
        const char *a;
        if (o->ind >= o->argc)
            return -1;
        a = o->argv[o->ind];
        if (a[0] != '-' || a[1] == '\0')
            return -1;
        if (strcmp(a, "--") == 0) {
            o->ind++;
            return -1;
        }
        o->next = a + 1;
        o->ind++;
    }
    c = (unsigned char)*o->next++;
    o->opt = c;
    p = c == ':' ? NULL : strchr(spec, c);
    if (!p)
        return '?';
    if (p[1] == ':') {
        if (*o->next) {
            o->arg = o->next;
            o->next = NULL;
        } else if (o->ind < o->argc) {
            o->arg = o->argv[o->ind++];
        } else {
            return ':';
        }
    }
    return c;
}
