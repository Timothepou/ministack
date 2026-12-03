#ifndef LOG_H
#define LOG_H

#include <stdio.h>

enum { LOG_ERROR = 0, LOG_WARN = 1, LOG_INFO = 2, LOG_DEBUG = 3 };

/* Journal horodaté avec l'horloge virtuelle. f == NULL : journal muet. */
void log_init(FILE *f, int level);
int log_level(void);
void log_set_level(int level);
int log_level_parse(const char *s);
void log_msg(int level, const char *tag, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;

#endif
