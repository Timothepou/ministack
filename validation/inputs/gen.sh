#!/usr/bin/env bash
# Régénère les fichiers .pcap d'entrée à partir des scripts .pkt et des octets ci-dessous.
# Outil de maintenance : les .pcap sont versionnés et ne changent pas d'un run à l'autre.
# usage : BIN_DIR=../../build/bin ./gen.sh
set -eu
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${BIN_DIR:-$HERE/../../build/bin}"
cd "$HERE"

hex2bin() { # écrit sur stdout les octets d'une chaîne hexadécimale
    local h
    h="$(printf '%s' "$*" | tr -d ' \n')"
    printf "$(printf '%s' "$h" | sed 's/../\\x&/g')"
}

for s in basic arp icmp udp dns tcp_echo tcp_misc tcp_retx tcp_bigwin client forward frags big malformed; do
    "$BIN_DIR/pktgen" -o "$s.pcap" "$s.pkt" >/dev/null
done
"$BIN_DIR/pktgen" -s 64 -o snap.pcap big.pkt >/dev/null
"$BIN_DIR/pktgen" -R -o raw.pcap basic.pkt >/dev/null

# Fichier big-endian (microsecondes) contenant une requête ARP.
{
    hex2bin a1b2c3d4 0002 0004 00000000 00000000 0000ffff 00000001
    hex2bin 00000005 00000010 0000002a 0000003c
    hex2bin ffffffffffff 020000000002 0806 0001 0800 06 04 0001 020000000002 0a000002 000000000000 0a000001
} >bigendian.pcap

# Fichier little-endian à horodatage en nanosecondes.
{
    hex2bin 4d3cb2a1 0200 0400 00000000 00000000 ffff0000 01000000
    hex2bin 07000000 15cd5b07 2a000000 2a000000
    hex2bin ffffffffffff 020000000002 0806 0001 0800 06 04 0001 020000000002 0a000002 000000000000 0a000001
} >nsec.pcap

# Fichier tronqué au milieu du dernier enregistrement.
size=$(wc -c <basic.pcap)
head -c $((size - 10)) basic.pcap >truncated.pcap

printf 'this is not a pcap file!' >badmagic.pcap
printf 'short' >short.pcap
echo "inputs regenerated"
