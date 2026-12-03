#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>

#include "addr.h"
#include "buf.h"

#define DNS_HLEN 12
#define DNS_PORT 53
#define DNS_MAX_NAME 256
#define DNS_MAX_Q 4
#define DNS_MAX_RR 16

#define DNS_T_A 1
#define DNS_T_NS 2
#define DNS_T_CNAME 5
#define DNS_T_SOA 6
#define DNS_T_PTR 12
#define DNS_T_MX 15
#define DNS_T_TXT 16
#define DNS_T_AAAA 28
#define DNS_T_ANY 255

#define DNS_C_IN 1

#define DNS_F_QR 0x8000
#define DNS_F_AA 0x0400
#define DNS_F_TC 0x0200
#define DNS_F_RD 0x0100
#define DNS_F_RA 0x0080

#define DNS_RCODE_NOERROR 0
#define DNS_RCODE_FORMERR 1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3
#define DNS_RCODE_NOTIMP 4
#define DNS_RCODE_REFUSED 5

typedef struct {
    char name[DNS_MAX_NAME];
    uint16_t type;
    uint16_t cls;
} dns_q_t;

typedef struct {
    char name[DNS_MAX_NAME];
    uint16_t type;
    uint16_t cls;
    uint32_t ttl;
    uint16_t rdlen;
    char rdata[DNS_MAX_NAME + 32]; /* forme texte */
    int section;                   /* 1 réponse, 2 autorité, 3 additionnel */
} dns_rr_t;

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount, ancount, nscount, arcount;
    dns_q_t q[DNS_MAX_Q];
    int nq;
    dns_rr_t rr[DNS_MAX_RR];
    int nrr;
} dns_msg_t;

enum { DNS_OK = 0, DNS_ESHORT = -1, DNS_ENAME = -2, DNS_ELOOP = -3, DNS_ETOOMANY = -4, DNS_ERDATA = -5 };

/* Lit un nom (avec pointeurs de compression) à *pos ; avance *pos après le nom d'origine. */
int dns_read_name(const uint8_t *msg, size_t len, size_t *pos, char *out, size_t cap);
int dns_write_name(wbuf_t *b, const char *name);
int dns_parse(const uint8_t *p, size_t len, dns_msg_t *m);
const char *dns_strerror(int err);
void dns_describe(const dns_msg_t *m, char *out, size_t cap);
size_t dns_build_query(uint8_t *out, size_t cap, uint16_t id, const char *name, uint16_t type, int rd);
/* Réponse à la première question de q, avec nans adresses A (nom compressé vers la question). */
size_t dns_build_response(uint8_t *out, size_t cap, const dns_msg_t *q, int rcode, const ip4_t *answers,
                          int nans, uint32_t ttl);
const char *dns_type_name(uint16_t type);
uint16_t dns_type_parse(const char *s);
const char *dns_rcode_name(int rcode);
int dns_name_eq(const char *a, const char *b);

#endif
