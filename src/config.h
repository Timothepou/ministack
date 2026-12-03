#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

#define CFG_MAX_ENTRIES 128
#define CFG_NAME_LEN 32
#define CFG_VALUE_LEN 128

/* Fichier de configuration à sections :
 *   # commentaire
 *   [section]
 *   cle = valeur
 * Une même clé peut apparaître plusieurs fois (valeurs multiples). */
typedef struct {
    char section[CFG_NAME_LEN];
    char key[CFG_NAME_LEN];
    char value[CFG_VALUE_LEN];
    int line;
    int used;
} cfg_entry_t;

typedef struct {
    cfg_entry_t e[CFG_MAX_ENTRIES];
    int n;
} config_t;

void config_init(config_t *c);
/* 0 si succès ; sinon err contient "ligne N: message". */
int config_parse(config_t *c, const char *text, char *err, size_t errcap);
int config_load(config_t *c, const char *path, char *err, size_t errcap);
const char *config_get(const config_t *c, const char *section, const char *key);
/* Valeur entière avec défaut (conversion atoi). */
int config_get_int(const config_t *c, const char *section, const char *key, int def);
int config_get_bool(const config_t *c, const char *section, const char *key, int def);
/* Itération sur les valeurs multiples : renvoie l'entrée suivante après *iter (commencer à 0). */
const cfg_entry_t *config_next(const config_t *c, const char *section, const char *key, int *iter);
/* Marque une entrée comme consommée ; config_unused liste ensuite les clés inconnues. */
void config_mark(config_t *c, const char *section, const char *key);
const cfg_entry_t *config_first_unused(const config_t *c);

#endif
