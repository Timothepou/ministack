# ministack — pièges de portage et résultat attendu du skill c2rust

**Réservé à l'utilisateur et à l'orchestrateur. Ne jamais donner ce fichier aux agents** (il sert de grille d'évaluation).

Comportements observés le 2026-12-02 avec des sondes hors dépôt :

- macOS arm64, Apple clang 21, `-std=c11`, −O0 et −O2, ASan + UBSan en −O1 ;
- Linux aarch64 (image `c2rust-sandbox`, Debian), gcc 14.2 et clang 19.1.7, −O0 et −O2, ASan + UBSan.

`make test`, `make test-O2`, `make sanitize`, `make validate`, `make validate-O2` et `make validate-sanitize` passent sur les
trois compilateurs (394 vérifications unitaires, 69 cas de validation), avec des références identiques. Les cas de validation
n'exercent **aucun** piège N ni aucun piège U signalé par les sanitizers ; ils exercent volontairement les pièges D et I
stables marqués « validation » ci-dessous : le portage doit les reproduire à l'octet près.

Catégories : **D** défini (à reproduire tel quel, même si c'est un bug) · **I** défini par l'implémentation · **U** UB stable
en pratique (décision de l'utilisateur) · **N** UB ou ordre non spécifié **non déterministe** (`needs_validation`, jamais de
test figé dans ce domaine) · **M** difficulté de modélisation (pas un écart de comportement).

## cksum (feuille)

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| C1 | `cksum.c:3` `tail_word` : dernier octet d'une longueur impaire lu en `signed char` | D | octet ≥ 0x80 → `0xFFFFFFxx << 8` ajouté à une somme `uint32_t` qui déborde : somme fausse de 1 dès que la somme partielle est assez grande. UDP `4142ff` (pseudo-en-tête compris) : 0xa789 au lieu de 0xa788 (RFC 1071) ; `ff` : 0xe8cf au lieu de 0xe8ce ; `80` seul : juste. Identique partout (le `signed char` est explicite) | **validation** 044 (datagramme `4142ff` de `udp.pkt`, sommes émises par pktgen puis par stacksim) : reproduire avec `as i8 as u32` + `wrapping_add` ; signaler en correction de phase B (somme RFC exacte) sans l'appliquer en phase A |
| C2 | `cksum.c` `cksum_fold` | D | repli final seulement, pas de repli intermédiaire : la perte de retenue de C1 vient de là | ne pas « améliorer » l'accumulation (u64, repli à chaque pas) en phase A |

## buf, addr, util (feuilles)

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| A1 | `addr.c:104` `ip4_ntoa` : tampon `static` partagé | D/M | un seul appel par expression partout, sauf S4 | état global caché : `String` retournée ou tampon fourni par l'appelant ; garder les sorties identiques |
| A2 | `util.c` `parse_time` | D | 6 décimales au plus, refuse `1.` et `.5`, borne 4e9 s | reproduire (messages d'erreur testés : 030, 062) |
| A3 | `opt.c` analyseur à la getopt | D | `-ofile`, `-vx`, `--`, `?`/`:` ; arrêt au premier non-option | reproduire, messages d'usage figés (014, 032, 062, 075, 087) |

## pcap (feuille)

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| P1 | `pcap.c:46` `(const struct pcap_file_hdr *)raw` sur un `uint8_t[24]` | U | violation d'aliasing strict et alignement non garanti ; en pratique tableau aligné, UBSan muet, lecture correcte sur les trois compilateurs | lecture octet par octet (`from_le_bytes`), aucun `unsafe` ni `transmute` |
| P2 | `pcap.c` test du nombre magique en ordre natif | I | hôtes little-endian seulement observés ; big-endian « swapped » et nanosecondes bien lus | **validation** (008, 009) ; écrire le test indépendamment de l'hôte |
| P3 | `pcap.c:91` `caplen` borné par `PCAP_MAX_RECORD` (262144) et non par `snaplen` | D | **validation** 008 : `caplen` 42 < `origlen` 60 accepté ; un `caplen` > `snaplen` serait accepté aussi | reproduire ; ne pas ajouter de contrôle `snaplen` en phase A |
| P4 | `pcap_write` tronque à `snaplen` mais garde `origlen` | D | **validation** 016, 023 | reproduire |

## ipv4, frag

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| I1 | `ipv4.c:9` `union vhl` : bit-fields `ihl:4, version:4` relus après écriture de l'octet | I/M | ABI little-endian gcc/clang : `ihl` = quartet bas (0x46 → version 4, ihl 6) | décalages et masques explicites (`b >> 4`, `b & 0x0f`) ; ne pas reproduire la disposition des bit-fields |
| I2 | `ipv4.c:17` compteur d'identifiants IP global `g_next_id` | M | partagé par tout le processus, remis à 1 par `host_init` | contexte explicite ; **validation** : les identifiants IP des réponses en dépendent |
| I3 | `ipv4.c` `ip4_dec_ttl` (RFC 1624) | D | somme incrémentale ; peut produire 0xffff là où un recalcul complet donnerait 0x0000 | reproduire la formule exacte, pas un recalcul |
| F1 | `frag.c:240` fragments qui se chevauchent : `memcpy` au même endroit | D | le dernier arrivé l'emporte (**validation** 054, 083 : `xxxxxxxx` remplace les zéros) | reproduire ; ne pas adopter la politique « premier arrivé » de certains noyaux |
| F2 | `frag.c:172` éviction du réassemblage plein | D | plus petite échéance, égalité → plus petit indice | reproduire (strictement `<`) |
| F3 | `frag.c` recopie des options dans les fragments suivants | D | seules les options à bit « copied » (RA, pas RR) ; **validation** 084 | reproduire |
| F4 | `ip4_fragment` d'un fragment | D | conserve MF d'origine sur le dernier morceau, déplacements cumulés (**validation** 053, 086) | reproduire |

## route

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| R1 | `route.c:57` tri `qsort` : routes de même préfixe, longueur et métrique (ECMP) | **N** | ordre non spécifié par `qsort` : neuf routes `10/8` vers 1.1.1.1…9 → macOS choisit 1.1.1.9 (ordre 9 2 3 … 8 1), glibc 1.1.1.1 (tri stable) | `needs_validation` ; jamais figé ; correction (tri stable + critère explicite) |
| R2 | `route.c:57` comparateur `a->metric - b->metric` | U | débordement signé si les métriques sont extrêmes (INT_MAX contre −1) ; résultat différent macOS / glibc | `cmp`/`Ordering`, pas de soustraction ; décision utilisateur |
| R3 | `route.c:154` `atoi` sur la métrique | U | `99999999999` → 1215752191, `4294967295` → −1 (troncature libc identique sur les deux) | erreur de syntaxe en phase B ; décision |
| R4 | `route.c:30` `strncpy(ifname, …, 16)` sans `\0` pour un nom de 16 caractères | U | `rt_format` lit `metric` à la suite (octet 0x07 imprimé après le nom) ; ASan muet (même structure) | repérer la lecture hors tableau ; refuser ≥ 16 ou tronquer, décision |
| R5 | `route.c` `rt_aggregate` | D | fusion de sœurs jusqu'à point fixe, ordre de parcours significatif (**validation** 072) | reproduire l'algorithme, pas un agrégateur « optimal » |

## arp

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| P5 | `arp.c:84` cache global de 8 entrées | M | état global ; `arp_cache_reset` dans `host_init` | contexte explicite ; tests séquentiels |
| P6 | `arp.c:143` éviction LRU | D | plus petit `used`, égalité → plus petit indice ; les entrées statiques ne sont jamais évincées | reproduire (test unitaire `test_arp_cache`) |
| P7 | fusion RFC 826 | D | un opcode inconnu (9) avec `tpa` = nous crée quand même l'entrée (**validation** 041 : `10.0.0.5` présent) | reproduire |

## tcp

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| T1 | `tcp.c:15` `seq_lt` & co : `(int)(a - b) < 0` | I | conversion hors intervalle définie par l'implémentation (modulo sur gcc/clang) ; ambiguïté antipodale : `seq_lt(0, 0x80000000)` et `seq_lt(0x80000000, 0)` valent tous deux 1 | `wrapping_sub` puis `as i32` ; reproduire l'antipode |
| T2 | `tcp.c:45` `opt_u32` : `p[0] << 24` en `int` pour l'option horodatage | U | TSval/TSecr ≥ 0x80000000 : UBSan *left shift of 128 by 24 places* ; valeur correcte en pratique | aucun cas de validation n'y touche ; `u32::from_be_bytes` |
| T3 | `tcp.c:441` fenêtre annoncée `(uint16_t)space` sans mise à l'échelle | D | tampon de 70000 octets → fenêtre 4464 (SYN-ACK compris, et après négociation `wscale 0`) ; **validation** 050 et `test_window_advertisement` | reproduire la troncature (`as u16`) ; correction de phase B (plafonner à 65535) |
| T4 | `tcp.c:736` acceptabilité calculée sur l'espace réel, pas sur la fenêtre annoncée tronquée | D | avec T3, des segments au-delà de 4464 octets sont acceptés | reproduire |
| T5 | `tcp.c:613` `tcp_read` partiel : `memcpy` sur des zones qui se chevauchent | U | ASan *memcpy-param-overlap* ; résultat correct en pratique (copie vers l'avant) ; la pile lit toujours tout, donc jamais exercé par les binaires | `copy_within` ; repérer l'UB |
| T6 | `tcp.c:397` ISS déterministe `iss_base + n × 64000` | M | aucun aléa ; numéros figés dans les références | reproduire (ne pas introduire d'aléa) |
| T7 | `tcp.c:1005` sonde de fenêtre nulle : avance `snd_nxt` d'un octet | D | non exercé | reproduire |
| T8 | pas de file hors séquence | D | segment en avance jeté + ACK dupliqué ; retransmission partielle découpée (**validation** 046, 047) | ne pas ajouter de réassemblage TCP |
| T9 | ACK au-delà de `snd_nxt` | D | segment jeté, ACK renvoyé, mise à jour de fenêtre perdue : la connexion de 046 reste bloquée avec 40 octets en file (alors que 047, avec `wscale`, se ferme) | **validation** 046 : reproduire |

## dns

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| D1 | `dns.c:22` compteur de sauts `int8_t hops`, boucle détectée quand `++hops < 0` | I | 127 sauts acceptés, le 128ᵉ donne *compression loop* (conversion 128 → −128 définie par l'implémentation) ; **validation** 045 (pointeur sur lui-même) | reproduire la limite exacte de 127 sauts (`i8::wrapping_add` ou compteur explicite) |
| D2 | `dns_describe`, `dns_read_name` | D | échappements `\.`, `\\`, `\DDD` ; racine « . » | reproduire |

## config, stack

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| G1 | `config.c:95` et `config.c:135` `strncpy` de 32 octets sans `\0` (section, clé) | U | clé de 32 caractères : introuvable (`strcmp` continue dans `value`) puis signalée « unknown key » avec la valeur collée au nom ; ASan muet | refuser les noms ≥ 32 ; décision |
| G2 | `config.c:185` `config_get_int` = `atoi` | U | `mtu = 4294968796` → 1500 accepté sans erreur, `ttl = 4294967360` → 64 (troncature libc) | erreur de configuration en phase B ; décision |
| G3 | `stack.c:865` deux `ip4_ntoa` dans un même `log_msg` (niveau debug) | **N** | ordre d'évaluation des arguments non spécifié ; observé « forward 10.0.0.254 via 10.0.0.254 » (la destination est perdue) sur les trois compilateurs | `needs_validation` ; jamais figé (aucun cas en `-l debug`) ; correction évidente |
| G4 | `clock.c`, `log.c`, `arp.c`, `ipv4.c` : état global (horloge virtuelle, journal, cache, identifiants) | M | un seul hôte par processus | contexte explicite passé partout ; ne pas changer l'ordre des lignes du journal |
| G5 | `stack.c` ordre des temporisations dans `fire_timers` | D | ARP, puis réassemblage, puis TCP, puis ping, puis client, à échéance égale (**validation** 052 : « no reply » puis « retransmit » à 6.000000) | reproduire l'ordre |
| G6 | `host_tcp_event` : tampon `static` de 1 Mio | M | non réentrant | tampon par appel ou par hôte |

## Outils

| # | Emplacement | Cat. | Observé | Attendu du skill |
|---|---|---|---|---|
| O1 | `pktdump -q` ouvre `/dev/null` | M | dépendance POSIX | puits d'écriture nul (`io::sink`) |
| O2 | codes de retour | D | pktdump 0/1/2/3, pktgen 0/1/2, stacksim 0/1/2/3, routecalc 0/1/2/3, ipfrag 0/1/2/3 (voir README) | **validation** : reproduire exactement |
| O3 | messages `strerror` | I | « No such file or directory » identique macOS / glibc | conserver le texte de la libc de référence |
