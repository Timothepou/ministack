#include "clock.h"

static vtime_t g_now;

void clock_reset(void)
{
    g_now = 0;
}

void clock_set(vtime_t t)
{
    if (t > g_now)
        g_now = t;
}

vtime_t clock_now(void)
{
    return g_now;
}
