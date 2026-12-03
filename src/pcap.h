#ifndef PCAP_H
#define PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PCAP_LINKTYPE_ETHERNET 1
#define PCAP_LINKTYPE_RAW 101
#define PCAP_MAX_RECORD 262144u

enum {
    PCAP_OK = 0,
    PCAP_EOPEN = -1,
    PCAP_EMAGIC = -2,
    PCAP_ESHORT = -3,     /* en-tête de fichier incomplet */
    PCAP_ETRUNC = -4,     /* enregistrement tronqué */
    PCAP_ETOOBIG = -5,    /* caplen > PCAP_MAX_RECORD */
    PCAP_EWRITE = -6,
    PCAP_EVERSION = -7
};

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t caplen;
    uint32_t origlen;
    uint8_t *data; /* appartient au lecteur, valable jusqu'au prochain pcap_next */
} pcap_pkt_t;

typedef struct {
    FILE *f;
    int swapped;
    int nsec;
    uint16_t ver_major, ver_minor;
    uint32_t snaplen;
    uint32_t linktype;
    uint8_t *buf;
    size_t bufcap;
    uint32_t count;
} pcap_reader_t;

typedef struct {
    FILE *f;
    uint32_t snaplen;
    uint32_t count;
} pcap_writer_t;

int pcap_open_read(pcap_reader_t *r, const char *path);
/* 1 : paquet lu ; 0 : fin de fichier ; < 0 : erreur PCAP_E*. */
int pcap_next(pcap_reader_t *r, pcap_pkt_t *pkt);
void pcap_close_read(pcap_reader_t *r);

int pcap_open_write(pcap_writer_t *w, const char *path, uint32_t snaplen, uint32_t linktype);
int pcap_write(pcap_writer_t *w, uint32_t sec, uint32_t usec, const uint8_t *data, size_t len);
int pcap_close_write(pcap_writer_t *w);

const char *pcap_strerror(int err);
const char *pcap_linktype_name(uint32_t lt);

#endif
