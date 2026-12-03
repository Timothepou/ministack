#ifndef OPT_H
#define OPT_H

/* Analyseur d'options minimal à la getopt (POSIX), sans état global. */
typedef struct {
    int argc;
    char **argv;
    int ind;          /* indice du prochain argument à examiner */
    const char *arg;  /* argument de l'option courante */
    int opt;          /* caractère de l'option fautive en cas d'erreur */
    const char *next; /* suite d'un groupe "-abc" */
} opt_t;

void opt_init(opt_t *o, int argc, char **argv);
/* Renvoie le caractère d'option, -1 en fin d'options, '?' si inconnue, ':' si argument manquant. */
int opt_next(opt_t *o, const char *spec);

#endif
