#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>
#include <stdint.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t size);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

/* Retire les blancs en tête et en fin (modifie la chaîne, renvoie le début utile). */
char *str_trim(char *s);
int str_ieq(const char *a, const char *b);
int str_startswith(const char *s, const char *prefix);
/* Copie bornée qui termine toujours par '\0' ; renvoie la longueur de src. */
size_t str_copy(char *dst, const char *src, size_t cap);

/* Entiers : décimal ou 0x..., strict (pas de signe, pas de caractère résiduel). 0 si succès. */
int parse_u32(const char *s, uint32_t *out);
int parse_long(const char *s, long *out, long min, long max);
/* Temps "S[.ffffff]" en microsecondes. */
int parse_time(const char *s, uint64_t *us);
void format_time(uint64_t us, char *out, size_t cap);

/* Lit un fichier entier ("-" = entrée standard). 0 si succès, -1 sinon (errno positionné). */
int read_file(const char *path, char **out, size_t *len);

#endif
