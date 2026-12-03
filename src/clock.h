#ifndef CLOCK_H
#define CLOCK_H

#include <stdint.h>

/* Horloge virtuelle en microsecondes, partagée par toute la pile. */
typedef uint64_t vtime_t;

#define VT_SEC(s) ((vtime_t)(s) * 1000000ULL)
#define VT_MS(ms) ((vtime_t)(ms) * 1000ULL)
#define VT_NEVER ((vtime_t)-1)

void clock_reset(void);
void clock_set(vtime_t t);
vtime_t clock_now(void);

#endif
