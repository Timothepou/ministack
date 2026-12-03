/* eth, arp, ipv4, frag, route, icmp, udp, dns */
#include <stdlib.h>
#include <string.h>

#include "arp.h"
#include "buf.h"
#include "cksum.h"
#include "dns.h"
#include "eth.h"
#include "frag.h"
#include "icmp.h"
#include "ipv4.h"
#include "minitest.h"
#include "route.h"
#include "udp.h"

static mac_t mk_mac(uint8_t last)
{
    mac_t m = {{2, 0, 0, 0, 0, last}};
    return m;
}

TEST(test_eth)
{
    uint8_t f[64];
    eth_hdr_t e;
    mac_t a = mk_mac(1), b = mk_mac(2);
    CHECK_EQ_U(eth_build(f, sizeof f, &a, &b, ETHERTYPE_ARP), 14);
    CHECK_EQ_I(eth_parse(f, 14, &e), 0);
    CHECK(mac_eq(&e.dst, &a));
    CHECK_EQ_U(e.type, ETHERTYPE_ARP);
    CHECK_EQ_U(eth_pad(f, 20, sizeof f), 60);
    CHECK_EQ_U(f[59], 0);
    /* étiquette 802.1Q */
    put_be16(f + 12, ETHERTYPE_VLAN);
    put_be16(f + 14, 0x6064);
    put_be16(f + 16, ETHERTYPE_IPV4);
    CHECK_EQ_I(eth_parse(f, 18, &e), 0);
    CHECK_EQ_I(e.has_vlan, 1);
    CHECK_EQ_U(e.vlan_id, 100);
    CHECK_EQ_U(e.vlan_pcp, 3);
    CHECK_EQ_U(e.hlen, 18);
    CHECK_EQ_I(eth_parse(f, 16, &e), -1);
}

TEST(test_arp_packet)
{
    arp_pkt_t a, b;
    uint8_t buf[ARP_LEN];
    char d[96];
    mac_t m = mk_mac(2);
    arp_make(&a, ARP_OP_REQUEST, &m, 0x0a000002, &MAC_ZERO, 0x0a000001);
    CHECK_EQ_U(arp_build(buf, sizeof buf, &a), ARP_LEN);
    CHECK_EQ_I(arp_parse(buf, sizeof buf, &b), ARP_OK);
    CHECK_EQ_U(b.tpa, 0x0a000001);
    arp_describe(&b, d, sizeof d);
    CHECK_STR(d, "who-has 10.0.0.1 tell 10.0.0.2");
    b.tpa = b.spa;
    arp_describe(&b, d, sizeof d);
    CHECK_STR(d, "gratuitous 10.0.0.2 is-at 02:00:00:00:00:02");
    CHECK_EQ_I(arp_parse(buf, 20, &b), ARP_ESHORT);
    buf[1] = 6;
    CHECK_EQ_I(arp_parse(buf, sizeof buf, &b), ARP_EFORMAT);
}

TEST(test_arp_cache)
{
    mac_t m, out;
    int i;
    arp_cache_reset();
    arp_cache_set_timeout(VT_SEC(10));
    m = mk_mac(9);
    CHECK_EQ_I(arp_cache_add_static(0x0a0000fe, &m), 0);
    for (i = 1; i <= 7; i++) {
        m = mk_mac((uint8_t)i);
        CHECK_EQ_I(arp_cache_update(0x0a000000u + (uint32_t)i, &m, VT_SEC(i), 0), 0);
    }
    CHECK_EQ_I(arp_cache_count(), 8);
    /* 10.0.0.1 est rafraîchie par une consultation : la victime LRU devient 10.0.0.2 */
    CHECK(arp_cache_lookup(0x0a000001, &out, VT_SEC(8)));
    m = mk_mac(42);
    CHECK_EQ_I(arp_cache_update(0x0a00002a, &m, VT_SEC(8), 0), 0);
    CHECK(!arp_cache_lookup(0x0a000002, &out, VT_SEC(8)));
    CHECK(arp_cache_lookup(0x0a000001, &out, VT_SEC(8)));
    CHECK_EQ_U(out.b[5], 1);
    /* expiration (pas pour l'entrée statique) */
    CHECK(!arp_cache_lookup(0x0a000003, &out, VT_SEC(13)));
    CHECK_EQ_I(arp_cache_expire(VT_SEC(100)), 6);
    CHECK(arp_cache_lookup(0x0a0000fe, &out, VT_SEC(100)));
    CHECK_EQ_I(arp_cache_update(0x0a000063, &m, VT_SEC(100), 1), -1);
    arp_cache_reset();
}

static size_t make_ip(uint8_t *buf, size_t payload, uint16_t frag, uint16_t id)
{
    ip4_hdr_t h;
    size_t hl, i;
    ip4_hdr_init(&h, 0x0a000002, 0x0a000001, IPP_UDP, 64, payload);
    h.frag = frag;
    h.id = id;
    hl = ip4_build_hdr(buf, 2000, &h);
    for (i = 0; i < payload; i++)
        buf[hl + i] = (uint8_t)i;
    return hl + payload;
}

TEST(test_ipv4_header)
{
    uint8_t p[100];
    ip4_hdr_t h;
    size_t n = make_ip(p, 8, IP4_DF, 0x1234);
    CHECK_EQ_U(n, 28);
    CHECK_EQ_U(p[0], 0x45);
    CHECK_EQ_I(ip4_parse(p, n, &h, 1), IP4_OK);
    CHECK_EQ_U(h.ihl, 5);
    CHECK_EQ_U(h.id, 0x1234);
    CHECK(!ip4_is_fragment(&h));
    CHECK_EQ_I(ip4_parse(p, 10, &h, 1), IP4_ESHORT);
    CHECK_EQ_I(ip4_parse(p, 27, &h, 1), IP4_ELEN);
    p[10] ^= 1;
    CHECK_EQ_I(ip4_parse(p, n, &h, 1), IP4_ECKSUM);
    CHECK_EQ_I(ip4_parse(p, n, &h, 0), IP4_OK);
    p[10] ^= 1;
    CHECK_EQ_U(ip4_dec_ttl(p), 63);
    CHECK_EQ_U(cksum(p, 20), 0);
    p[0] = 0x65;
    CHECK_EQ_I(ip4_parse(p, n, &h, 0), IP4_EVERSION);
    p[0] = 0x44;
    CHECK_EQ_I(ip4_parse(p, n, &h, 0), IP4_EHLEN);
}

TEST(test_ipv4_options)
{
    ip4_hdr_t h;
    uint8_t p[80];
    char d[128];
    const uint8_t rr[] = {7, 11, 8, 10, 0, 0, 1, 0, 0, 0, 0, 1};
    ip4_hdr_init(&h, 1, 2, IPP_ICMP, 1, 0);
    memcpy(h.opts, rr, sizeof rr);
    h.opt_len = sizeof rr;
    h.total_len = (uint16_t)ip4_hlen(&h);
    CHECK_EQ_U(ip4_build_hdr(p, sizeof p, &h), 32);
    CHECK_EQ_U(p[0], 0x48);
    CHECK_EQ_I(ip4_opts_describe(rr, sizeof rr, d, sizeof d), 0);
    CHECK_STR(d, "RR{10.0.0.1},NOP");
    CHECK_EQ_I(ip4_opts_describe(rr, 3, d, sizeof d), -1);
    CHECK_STR(ip_proto_name(IPP_TCP), "TCP");
    CHECK(ip_proto_name(200) == NULL);
}

struct collect {
    uint8_t pkts[8][1600];
    size_t lens[8];
    int n;
};

static int collect_emit(void *ctx, const uint8_t *pkt, size_t len)
{
    struct collect *c = ctx;
    if (c->n >= 8)
        return -1;
    memcpy(c->pkts[c->n], pkt, len);
    c->lens[c->n++] = len;
    return 0;
}

TEST(test_fragment)
{
    static uint8_t p[2000];
    static struct collect c;
    ip4_hdr_t h;
    size_t n = make_ip(p, 1000, 0, 7);

    memset(&c, 0, sizeof c);
    CHECK_EQ_I(ip4_fragment(p, n, 400, collect_emit, &c), 3);
    CHECK_EQ_U(c.lens[0], 396);
    CHECK_EQ_I(ip4_parse(c.pkts[0], c.lens[0], &h, 1), IP4_OK);
    CHECK_EQ_U(h.frag, IP4_MF);
    CHECK_EQ_I(ip4_parse(c.pkts[2], c.lens[2], &h, 1), IP4_OK);
    CHECK_EQ_U(ip4_frag_offset(&h), 752);
    CHECK_EQ_U(h.total_len, 268);
    CHECK_EQ_U(c.pkts[2][20], (uint8_t)752);
    memset(&c, 0, sizeof c);
    CHECK_EQ_I(ip4_fragment(p, n, 1500, collect_emit, &c), 1);
    n = make_ip(p, 1000, IP4_DF, 8);
    CHECK_EQ_I(ip4_fragment(p, n, 400, collect_emit, &c), FRAG_EDF);
    n = make_ip(p, 1000, 0, 9);
    CHECK_EQ_I(ip4_fragment(p, n, 27, collect_emit, &c), FRAG_EMTU);
}

TEST(test_reassemble)
{
    static uint8_t p[2000], out[2000];
    static struct collect c;
    reasm_t r;
    size_t n = make_ip(p, 1000, 0, 7), olen = 0;

    memset(&c, 0, sizeof c);
    ip4_fragment(p, n, 400, collect_emit, &c);
    reasm_init(&r, VT_SEC(30));
    CHECK_EQ_I(reasm_input(&r, c.pkts[2], c.lens[2], 0, out, sizeof out, &olen), REASM_PENDING);
    CHECK_EQ_I(reasm_input(&r, c.pkts[0], c.lens[0], 0, out, sizeof out, &olen), REASM_PENDING);
    CHECK_EQ_I(reasm_input(&r, c.pkts[0], c.lens[0], 0, out, sizeof out, &olen), REASM_PENDING);
    CHECK_EQ_U(r.overlaps, 1);
    CHECK_EQ_I(reasm_pending(&r), 1);
    CHECK_EQ_I(reasm_input(&r, c.pkts[1], c.lens[1], 0, out, sizeof out, &olen), REASM_DONE);
    CHECK_EQ_U(olen, n);
    CHECK_MEM(out, p, n);
    CHECK_EQ_I(reasm_pending(&r), 0);
    /* expiration */
    CHECK_EQ_I(reasm_input(&r, c.pkts[0], c.lens[0], VT_SEC(1), out, sizeof out, &olen), REASM_PENDING);
    CHECK_EQ_U(reasm_next_deadline(&r), VT_SEC(31));
    CHECK_EQ_I(reasm_expire(&r, VT_SEC(30), NULL, NULL), 0);
    CHECK_EQ_I(reasm_expire(&r, VT_SEC(31), NULL, NULL), 1);
    CHECK_EQ_U(r.timeouts, 1);
    /* fragment non final de longueur non multiple de 8 */
    {
        uint8_t bad[64];
        size_t bn = make_ip(bad, 13, IP4_MF, 3);
        CHECK_EQ_I(reasm_input(&r, bad, bn, 0, out, sizeof out, &olen), REASM_EINVAL);
    }
    reasm_free(&r);
}

TEST(test_route_lookup)
{
    rtable_t t;
    const route_t *r;
    ip4_t nh;
    char err[128], line[128];
    rt_init(&t);
    CHECK_EQ_I(rt_parse_line(&t, "default via 10.0.0.254", err, sizeof err), RT_OK);
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.0/24 dev eth0", err, sizeof err), RT_OK);
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.0/8 via 10.0.0.1 metric 20", err, sizeof err), RT_OK);
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.0/8 via 10.0.0.2 metric 10", err, sizeof err), RT_OK);
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.0/8 via 10.0.0.2 metric 30", err, sizeof err), RT_EEXIST);
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.1/8 via 10.0.0.2", err, sizeof err), RT_EHOST);
    CHECK_STR(err, "host bits set in '10.0.0.1/8'");
    CHECK_EQ_I(rt_parse_line(&t, "10.0.0.0/8 gw 1.2.3.4", err, sizeof err), RT_ESYNTAX);
    CHECK_STR(err, "unknown keyword 'gw'");
    CHECK_EQ_I(rt_nexthop(&t, 0x0a000005, &nh, &r), RT_OK);
    CHECK_EQ_U(nh, 0x0a000005);
    CHECK_EQ_I(rt_nexthop(&t, 0x0a010101, &nh, &r), RT_OK);
    CHECK_EQ_U(nh, 0x0a000002);
    CHECK_EQ_I(r->metric, 10);
    CHECK_EQ_I(rt_nexthop(&t, 0x08080808, &nh, &r), RT_OK);
    rt_format(r, line, sizeof line);
    CHECK_STR(line, "default via 10.0.0.254 dev eth0 metric 0");
    CHECK_EQ_I(rt_del(&t, 0, 0), RT_OK);
    CHECK_EQ_I(rt_nexthop(&t, 0x08080808, &nh, &r), RT_ENOENT);
}

TEST(test_route_aggregate)
{
    rtable_t t;
    char err[64];
    rt_init(&t);
    rt_parse_line(&t, "192.168.0.0/24 via 10.0.0.1", err, sizeof err);
    rt_parse_line(&t, "192.168.1.0/24 via 10.0.0.1", err, sizeof err);
    rt_parse_line(&t, "192.168.2.0/23 via 10.0.0.1", err, sizeof err);
    rt_parse_line(&t, "192.168.4.0/24 via 10.0.0.9", err, sizeof err);
    CHECK_EQ_I(rt_aggregate(&t), 2);
    CHECK_EQ_I(t.n, 2);
    rt_sort(&t);
    CHECK_EQ_I(t.r[0].len, 24);
    CHECK_EQ_I(t.r[1].len, 22);
    CHECK_EQ_U(t.r[1].net, 0xc0a80000u);
}

TEST(test_icmp)
{
    uint8_t m[64], orig[40], err[80];
    icmp_msg_t msg;
    size_t n = icmp_build_echo(m, sizeof m, 0, 0x4d53, 2, (const uint8_t *)"abc", 3);
    CHECK_EQ_U(n, 11);
    CHECK_EQ_I(icmp_parse(m, n, &msg), ICMP_OK);
    CHECK_EQ_U(icmp_echo_id(&msg), 0x4d53);
    CHECK_EQ_U(icmp_echo_seq(&msg), 2);
    CHECK_EQ_U(msg.plen, 3);
    m[8] ^= 0xff;
    CHECK_EQ_I(icmp_parse(m, n, &msg), ICMP_ECKSUM);
    CHECK_EQ_I(icmp_parse(m, 4, &msg), ICMP_ESHORT);
    make_ip(orig, 20, 0, 1);
    n = icmp_build_error(err, sizeof err, ICMP_DEST_UNREACH, ICMP_PORT_UNREACH, 0, orig, 40);
    CHECK_EQ_U(n, 8 + 28);
    CHECK_STR(icmp_type_name(3, 3), "port unreachable");
    CHECK(icmp_is_error(ICMP_TIME_EXCEEDED));
    CHECK(!icmp_is_error(ICMP_ECHO_REQUEST));
}

TEST(test_udp)
{
    uint8_t d[64];
    udp_hdr_t u;
    size_t n = udp_build(d, sizeof d, 0x0a000001, 0x0a000002, 7, 5000, (const uint8_t *)"ping", 4, 1);
    CHECK_EQ_U(n, 12);
    CHECK_EQ_I(udp_parse(d, n, 0x0a000001, 0x0a000002, &u), UDP_OK);
    CHECK_EQ_U(u.dport, 5000);
    CHECK_EQ_I(udp_parse(d, n, 0x0a000001, 0x0a000003, &u), UDP_ECKSUM);
    put_be16(d + 6, 0);
    CHECK_EQ_I(udp_parse(d, n, 0x0a000001, 0x0a000003, &u), UDP_OK);
    put_be16(d + 4, 40);
    CHECK_EQ_I(udp_parse(d, n, 0x0a000001, 0x0a000002, &u), UDP_ELEN);
    CHECK_STR(udp_port_name(53), "domain");
}

TEST(test_dns_names)
{
    /* nom "www.test." à l'octet 12, puis pointeur vers 16 ("test.") */
    uint8_t m[64] = {0};
    char name[DNS_MAX_NAME];
    size_t pos = 12;
    const uint8_t q[] = {3, 'w', 'w', 'w', 4, 't', 'e', 's', 't', 0, 0xc0, 16, 0xc0, 28};
    memcpy(m + 12, q, sizeof q);
    CHECK_EQ_I(dns_read_name(m, 12 + sizeof q, &pos, name, sizeof name), DNS_OK);
    CHECK_STR(name, "www.test.");
    CHECK_EQ_U(pos, 22);
    CHECK_EQ_I(dns_read_name(m, 12 + sizeof q, &pos, name, sizeof name), DNS_OK);
    CHECK_STR(name, "test.");
    CHECK_EQ_U(pos, 24);
    /* pointeur vers lui-même : boucle */
    pos = 24;
    m[24] = 0xc0;
    m[25] = 24;
    CHECK_EQ_I(dns_read_name(m, 26, &pos, name, sizeof name), DNS_ELOOP);
    pos = 12;
    CHECK_EQ_I(dns_read_name(m, 15, &pos, name, sizeof name), DNS_ESHORT);
    CHECK(dns_name_eq("WWW.Test.", "www.test"));
    CHECK(!dns_name_eq("www.test", "ww.test"));
}

TEST(test_dns_query_response)
{
    uint8_t q[128], r[256];
    dns_msg_t *m = malloc(sizeof *m);
    ip4_t addrs[2] = {0x0a000050, 0x0a000051};
    char d[256];
    size_t n = dns_build_query(q, sizeof q, 0xbeef, "www.test", DNS_T_A, 1);
    CHECK_EQ_U(n, 12 + 10 + 4);
    CHECK_EQ_I(dns_parse(q, n, m), DNS_OK);
    dns_describe(m, d, sizeof d);
    CHECK_STR(d, "query 0xbeef rd A? www.test.");
    n = dns_build_response(r, sizeof r, m, DNS_RCODE_NOERROR, addrs, 2, 60);
    CHECK_EQ_I(dns_parse(r, n, m), DNS_OK);
    CHECK_EQ_I(m->nrr, 2);
    CHECK_STR(m->rr[1].rdata, "10.0.0.81");
    CHECK_STR(m->rr[1].name, "www.test.");
    dns_describe(m, d, sizeof d);
    CHECK_STR(d, "response 0xbeef NOERROR aa A? www.test. 2/0/0 A 10.0.0.80 A 10.0.0.81");
    CHECK_EQ_U(dns_build_query(q, sizeof q, 1, "a..b", DNS_T_A, 0), 0);
    CHECK_EQ_U(dns_type_parse("mx"), DNS_T_MX);
    CHECK_STR(dns_rcode_name(3), "NXDOMAIN");
    free(m);
}

void suite_proto(void)
{
    RUN(test_eth);
    RUN(test_arp_packet);
    RUN(test_arp_cache);
    RUN(test_ipv4_header);
    RUN(test_ipv4_options);
    RUN(test_fragment);
    RUN(test_reassemble);
    RUN(test_route_lookup);
    RUN(test_route_aggregate);
    RUN(test_icmp);
    RUN(test_udp);
    RUN(test_dns_names);
    RUN(test_dns_query_response);
}
