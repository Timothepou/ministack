# ministack

Pile IPv4 simulée en espace utilisateur, en C11 (environ 9 800 lignes de C). Aucun socket ni périphérique réseau :
les trames viennent de fichiers pcap et une horloge virtuelle, prise dans leurs horodatages, rythme les temporisations.
Tout est déterministe : mêmes entrées, mêmes sorties à l'octet près.

## Bibliothèque (`src/`, `libministack.a`)

| Module | Rôle |
|---|---|
| `util`, `opt`, `buf` | outils (lecture de fichiers, nombres, temps), analyseur d'options, curseurs big/little-endian, tampon extensible |
| `addr`, `cksum` | adresses MAC et IPv4, préfixes CIDR ; somme de contrôle Internet et pseudo-en-tête |
| `clock`, `log` | horloge virtuelle (µs) et journal horodaté |
| `pcap` | lecture (little/big-endian, µs/ns) et écriture de fichiers pcap |
| `eth`, `arp` | Ethernet et 802.1Q ; paquets ARP et cache à 8 entrées (LRU, entrées statiques, expiration) |
| `ipv4`, `frag` | en-tête et options IPv4 ; fragmentation et réassemblage (chevauchements, expiration) |
| `route` | table de routage, plus long préfixe, agrégation |
| `icmp`, `udp`, `dns` | messages ICMP (écho, erreurs), UDP, messages DNS avec compression de noms |
| `tcp` | segments et options, machine d'états RFC 793, retransmissions, TIME_WAIT, fenêtres et mise à l'échelle |
| `dissect` | décodage texte des trames, à la tcpdump |
| `config`, `pktscript` | fichier de configuration à sections ; langage de description de paquets |
| `stack` | hôte simulé : ARP, routage et relayage, réponses ICMP, écho UDP/TCP, serveur DNS, client ping et TCP |

## Binaires (`tools/`, construits dans `build/bin/`)

| Binaire | Usage | Codes de retour |
|---|---|---|
| `pktdump` | `pktdump [-v] [-x] [-s] [-q] [-c N] [-p PROTO,…] FICHIER.pcap` : affiche les trames | 0 ; 1 usage ; 2 fichier illisible ; 3 fichier tronqué |
| `pktgen` | `pktgen [-H] [-R] [-o SORTIE.pcap] [-s SNAPLEN] SCRIPT.pkt` : construit des trames (`-H` : vidage hexadécimal) | 0 ; 1 usage ; 2 erreur de script ou d'E/S |
| `stacksim` | `stacksim -c HÔTE.conf [-w SORTIE.pcap] [-t FIN] [-l NIVEAU] [-s] [-q] [ENTRÉE.pcap]` : fait tourner l'hôte | 0 ; 1 usage ; 2 configuration ; 3 entrée |
| `routecalc` | `routecalc -r ROUTES [-d] [-a] [ADRESSE…]` (adresses lues sur l'entrée standard sinon) | 0 ; 1 usage ; 2 table invalide ; 3 adresse invalide ou injoignable |
| `ipfrag` | `ipfrag -m MTU [-o SORTIE] ENTRÉE` ou `ipfrag -r [-t DÉLAI] [-o SORTIE] ENTRÉE` | 0 ; 1 usage ; 2 E/S ; 3 entrée tronquée |

Formats des scripts, des configurations et des sorties : [docs/FORMATS.md](docs/FORMATS.md).

```
make                    # bibliothèque et binaires
make test               # tests unitaires (-O0)
make test-O2            # mêmes tests en -O2
make sanitize           # tests unitaires sous ASan + UBSan
make validate           # tests de validation boîte noire
make validate-O2        # validation avec des binaires -O2
make validate-sanitize  # validation avec des binaires ASan + UBSan
```

## Tests unitaires (`tests/`)

Quatre suites (`base`, `proto`, `tcp`, `app`) sur `tests/minitest.h`, environ 400 vérifications.

## Tests de validation (`validation/`)

Tests fonctionnels en boîte noire : chaque cas lance un ou plusieurs binaires et compare leur sortie standard, leur sortie
d'erreur, leur code de retour et les fichiers qu'ils produisent à des références.

```
validation/
  run.sh        lance les cas : run.sh [-v] [-k] [FILTRE…]  (-v : diffs, -k : garde les sorties dans .out/)
  regen.sh      régénère les références — uniquement avec les binaires C d'origine
  lib.sh        fonctions communes (exécution, normalisation des chemins, comparaison)
  inputs/       scripts .pkt, pcap générés (versionnés), configurations, tables de routes ; gen.sh les régénère
  cases/NNN-nom/
    cmd                 ligne de commande bash ; $IN = inputs/, $OUT = répertoire de travail du cas
    stdin               entrée standard (facultatif)
    expected.stdout     sortie standard attendue (chemins remplacés par $IN / $OUT)
    expected.stderr     sortie d'erreur attendue
    expected.status     code de retour attendu (celui de la dernière commande)
    expected.files/     fichiers attendus dans $OUT, comparés octet par octet (facultatif)
```

Les binaires testés sont pris dans `BIN_DIR` (défaut : `build/bin`), ce qui permet de valider une autre implémentation
avec les mêmes cas :

```
BIN_DIR=/chemin/vers/les/binaires validation/run.sh
```

69 cas : pktdump (19), pktgen (13), stacksim (23), routecalc (6), ipfrag (8). Les scripts sont compatibles bash 3.2.
