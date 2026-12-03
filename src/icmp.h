#ifndef ICMP_H
#define ICMP_H

#include <stddef.h>
#include <stdint.h>

#define ICMP_HLEN 8

#define ICMP_ECHO_REPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_SOURCE_QUENCH 4
#define ICMP_REDIRECT 5
#define ICMP_ECHO_REQUEST 8
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAM_PROBLEM 12
#define ICMP_TIMESTAMP 13
#define ICMP_TIMESTAMP_REPLY 14

#define ICMP_NET_UNREACH 0
#define ICMP_HOST_UNREACH 1
#define ICMP_PROTO_UNREACH 2
#define ICMP_PORT_UNREACH 3
#define ICMP_FRAG_NEEDED 4

#define ICMP_EXC_TTL 0
#define ICMP_EXC_FRAGTIME 1

typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t cksum;
    uint32_t rest; /* id/seq pour l'écho, MTU pour "frag needed", passerelle pour redirect */
    const uint8_t *payload;
    size_t plen;
    int cksum_ok;
} icmp_msg_t;

enum { ICMP_OK = 0, ICMP_ESHORT = -1, ICMP_ECKSUM = -2 };

int icmp_parse(const uint8_t *p, size_t len, icmp_msg_t *m);
uint16_t icmp_echo_id(const icmp_msg_t *m);
uint16_t icmp_echo_seq(const icmp_msg_t *m);
size_t icmp_build(uint8_t *out, size_t cap, uint8_t type, uint8_t code, uint32_t rest, const uint8_t *data,
                  size_t dlen);
size_t icmp_build_echo(uint8_t *out, size_t cap, int reply, uint16_t id, uint16_t seq, const uint8_t *data,
                       size_t dlen);
/* Message d'erreur : recopie l'en-tête IP fautif et au plus 8 octets de données. */
size_t icmp_build_error(uint8_t *out, size_t cap, uint8_t type, uint8_t code, uint32_t rest, const uint8_t *orig,
                        size_t orig_len);
/* "echo request", "port unreachable", "time exceeded in-transit"... */
const char *icmp_type_name(uint8_t type, uint8_t code);
/* Un message ICMP d'erreur ne doit jamais en provoquer un autre. */
int icmp_is_error(uint8_t type);

#endif
