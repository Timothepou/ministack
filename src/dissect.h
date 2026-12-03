#ifndef DISSECT_H
#define DISSECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Classes de protocoles, utilisées pour le filtrage (pktdump -p). */
#define PROTO_ETH 0x01
#define PROTO_ARP 0x02
#define PROTO_IP 0x04
#define PROTO_ICMP 0x08
#define PROTO_UDP 0x10
#define PROTO_TCP 0x20
#define PROTO_DNS 0x40
#define PROTO_FRAG 0x80

typedef struct {
    int verbose;
    int hex;
    int raw_ip; /* trames sans en-tête Ethernet (LINKTYPE_RAW) */
} dissect_opts_t;

typedef struct {
    unsigned frames;
    unsigned bytes;
    unsigned arp;
    unsigned ipv4;
    unsigned icmp;
    unsigned udp;
    unsigned tcp;
    unsigned dns;
    unsigned frags;
    unsigned other;
    unsigned malformed;
    unsigned bad_cksum;
    unsigned truncated;
} dissect_stats_t;

void dissect_frame(FILE *out, const dissect_opts_t *o, dissect_stats_t *st, uint32_t idx, uint64_t ts_us,
                   const uint8_t *data, size_t caplen, size_t origlen);
/* Masque PROTO_* d'une trame. */
unsigned dissect_classify(const uint8_t *data, size_t len, int raw_ip);
/* "arp", "ip", "icmp", "udp", "tcp", "dns", "frag" -> PROTO_* ; 0 si inconnu. */
unsigned dissect_proto_parse(const char *name);
void dissect_stats_print(FILE *out, const dissect_stats_t *st);
void hexdump(FILE *out, const uint8_t *data, size_t len, const char *indent);

#endif
