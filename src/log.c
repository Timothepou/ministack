#include "log.h"

#include <stdarg.h>
#include <string.h>

#include "clock.h"
#include "util.h"

static FILE *g_out;
static int g_level = LOG_INFO;

void log_init(FILE *f, int level)
{
    g_out = f;
    g_level = level;
}

void log_set_level(int level)
{
    g_level = level;
}

int log_level(void)
{
    return g_level;
}

int log_level_parse(const char *s)
{
    static const char *const names[] = {"error", "warn", "info", "debug"};
    size_t i;
    for (i = 0; i < ARRAY_LEN(names); i++)
        if (str_ieq(s, names[i]))
            return (int)i;
    return -1;
}

void log_msg(int level, const char *tag, const char *fmt, ...)
{
    va_list ap;
    char ts[32];

    if (!g_out || level > g_level)
        return;
    format_time(clock_now(), ts, sizeof ts);
    fprintf(g_out, "%s %-5s ", ts, tag);
    va_start(ap, fmt);
    vfprintf(g_out, fmt, ap);
    va_end(ap);
    fputc('\n', g_out);
}
