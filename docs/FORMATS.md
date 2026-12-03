# Formats d'entrée et de sortie

## Script de paquets (`.pkt`, lu par `pktgen`)

Une commande par ligne ; `#` commence un commentaire. Les champs sont des mots `clé=valeur` ou des drapeaux `clé`.
Chaque commande de paquet produit une trame Ethernet horodatée, puis avance l'horloge du pas courant.

| Commande | Effet |
|---|---|
| `at T` | fixe l'horloge à `T` secondes (`1`, `2.5`, jusqu'à 6 décimales) |
| `wait D` | avance l'horloge de `D` |
| `step D` | pas ajouté après chaque trame (défaut `0.001`) |
| `set eth.src=M eth.dst=M ttl=N id=N` | valeurs par défaut (MAC `02:00:00:00:00:02` → `02:00:00:00:00:01`, TTL 64, id IP 1) |
| `arp request\|reply sha= spa= tha= tpa= [op=N]` | ARP ; une requête part en diffusion |
| `icmp echo\|reply\|unreach\|timex src= dst= [id= seq= code= rest= data=]` | ICMP ; `icmp type t=N` pour un type quelconque ; l'identifiant IP s'écrit `ipid=` |
| `udp src=IP:PORT dst=IP:PORT [data=] [nocksum]` | UDP |
| `tcp src=IP:PORT dst=IP:PORT [flags=SAFRPUEW] [seq= ack= win= urg= mss= ws= sackok ts=V,E data=]` | TCP (`flags=A` par défaut, fenêtre 65535) |
| `dns query src=IP:PORT dst=IP:PORT name=NOM [type=A\|MX\|…\|N] [qid=N] [rd]` | requête DNS |
| `ip src= dst= proto=N [data=]` | datagramme IPv4 brut |
| `raw data=…` | trame brute, sans bourrage |

Champs communs aux paquets IP : `id`, `ttl`, `tos`, `df`, `mf`, `off` (octets, multiple de 8), `ipopts=hex:…`,
`iplen` (longueur totale forcée), `ipcksum` (somme d'en-tête forcée), `cksum` (somme TCP/UDP/ICMP forcée).
Champs Ethernet : `eth.src`, `eth.dst`, `eth.type`, `vlan=N`, `nopad` (pas de bourrage à 60 octets), `snap=N` (longueur
capturée dans le pcap).

Valeurs de données : `"texte"` (échappements `\n \r \t \0 \\ \" \xHH`), `hex:0011aa` (`.` et `_` ignorés),
`fill:N` (motif `abc…z` répété), `zero:N`.

Erreurs : `fichier:ligne:colonne: message`, code de retour 2. Les trames précédant l'erreur sont déjà écrites.

## Configuration de l'hôte simulé (`stacksim -c`)

Fichier à sections `[section]` et lignes `clé = valeur` ; une clé inconnue est une erreur.

| Section | Clés |
|---|---|
| `[host]` | `name`, `mac` (obligatoire), `ip` = `ADRESSE/PRÉFIXE` (obligatoire), `gateway`, `mtu` (68–1500), `ttl`, `forwarding` (`on`/`off`) |
| `[arp]` | `static = IP MAC` (répétable), `timeout`, `retry` (secondes), `tries` |
| `[route]` | `add = PRÉFIXE\|default [via GW] [dev IF] [metric N]` (répétable) |
| `[icmp]` | `echo`, `errors` (`on`/`off`) |
| `[udp]` | `echo`, `discard` : listes de ports |
| `[tcp]` | `listen` (ports, service d'écho), `iss`, `mss`, `rcvbuf`, `wscale` (−1 : pas d'option), `rto`, `retries`, `msl` |
| `[dns]` | `record = NOM A ADRESSE` (répétable), `ttl` ; serveur sur le port 53 |
| `[ping]` | `target`, `count`, `interval`, `start`, `size`, `id` |
| `[client]` | `connect = IP:PORT`, `lport`, `start`, `send` (données envoyées puis fermeture) |
| `[reasm]` | `timeout` |
| `[log]` | `level` = `error`, `warn`, `info`, `debug` |

## Sorties

- `pktdump` : `#N SEC.USEC résumé`, puis avec `-v` des lignes détaillées indentées (`ip`, `tcp`, `udp`, `icmp`, `dns`,
  `eth`), avec `-x` un vidage hexadécimal, avec `-s` des statistiques.
- `stacksim` : journal `SEC.USEC étiquette message` sur la sortie standard, trames émises dans le pcap `-w`, état final
  (statistiques, cache ARP, routes, connexions TCP) avec `-s`.
- `routecalc` : une ligne par adresse (`via`, `dev`, route retenue) ou `unreachable`.
- `ipfrag` : une ligne par trame d'entrée, puis un bilan `in N out M …`.
