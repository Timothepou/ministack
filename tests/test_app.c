/* config, pktscript, dissect, hôte simulé */
#include <stdlib.h>
#include <string.h>

#include "arp.h"
#include "config.h"
#include "dissect.h"
#include "eth.h"
#include "ipv4.h"
#include "log.h"
#include "minitest.h"
#include "pktscript.h"
#include "stack.h"

TEST(test_config_parse)
{
    config_t c;
    char err[128];
    int it = 0, n = 0;
    const char *text = "# commentaire\n[host]\nname = alpha  # fin\nmtu=1400\n\n[udp]\necho = 7\necho = 9\n"
                       "[client]\nsend = \"a # b\\n\"\n";
    config_init(&c);
    CHECK_EQ_I(config_parse(&c, text, err, sizeof err), 0);
    CHECK_STR(config_get(&c, "host", "name"), "alpha");
    CHECK_EQ_I(config_get_int(&c, "host", "mtu", 0), 1400);
    CHECK_EQ_I(config_get_int(&c, "host", "ttl", 64), 64);
    CHECK_STR(config_get(&c, "client", "send"), "a # b\n");
    while (config_next(&c, "udp", "echo", &it))
        n++;
    CHECK_EQ_I(n, 2);
    config_mark(&c, "host", "name");
    CHECK_STR(config_first_unused(&c)->key, "mtu");
}

TEST(test_config_errors)
{
    config_t c;
    char err[128];
    config_init(&c);
    CHECK_EQ_I(config_parse(&c, "key = 1\n", err, sizeof err), -1);
    CHECK_STR(err, "line 1: key outside of any section");
    config_init(&c);
    CHECK_EQ_I(config_parse(&c, "[a]\n\n[b\n", err, sizeof err), -1);
    CHECK_STR(err, "line 3: bad section header");
    config_init(&c);
    CHECK_EQ_I(config_parse(&c, "[a]\nnovalue\n", err, sizeof err), -1);
    CHECK_STR(err, "line 2: expected 'key = value'");
    config_init(&c);
    CHECK_EQ_I(config_parse(&c, "[a]\nx = \"open\n", err, sizeof err), -1);
    CHECK_STR(err, "line 2: bad quoted value");
    CHECK_EQ_I(config_get_bool(&c, "a", "x", 7), 7);
}

typedef struct {
    uint8_t frames[8][1600];
    size_t len[8], caplen[8];
    uint64_t ts[8];
    int n;
} frames_t;

static int keep(void *ctx, uint64_t ts, const uint8_t *f, size_t len, size_t caplen)
{
    frames_t *fr = ctx;
    if (fr->n >= 8 || len > 1600)
        return -1;
    memcpy(fr->frames[fr->n], f, len);
    fr->len[fr->n] = len;
    fr->caplen[fr->n] = caplen;
    fr->ts[fr->n++] = ts;
    return 0;
}

TEST(test_pktscript_frames)
{
    static frames_t fr;
    char err[256];
    ip4_hdr_t h;
    const char *script = "at 2.5\n"
                         "arp request spa=10.0.0.2 tpa=10.0.0.1\n"
                         "udp src=10.0.0.2:53 dst=10.0.0.1:9 data=\"a\\x41\" ttl=3 df snap=30\n"
                         "wait 1\n"
                         "icmp echo src=1.2.3.4 dst=5.6.7.8 id=9 seq=1 ipid=77 data=fill:100 vlan=5\n";
    memset(&fr, 0, sizeof fr);
    CHECK_EQ_I(pktscript_run(script, "t.pkt", keep, &fr, err, sizeof err), 3);
    CHECK_EQ_U(fr.ts[0], 2500000);
    CHECK_EQ_U(fr.ts[1], 2501000);
    CHECK_EQ_U(fr.ts[2], 3502000);
    CHECK_EQ_U(fr.len[0], 60);
    CHECK_EQ_U(fr.frames[0][0], 0xff);
    CHECK_EQ_U(fr.caplen[1], 30);
    CHECK_EQ_I(ip4_parse(fr.frames[1] + 14, fr.len[1] - 14, &h, 1), IP4_OK);
    CHECK_EQ_U(h.ttl, 3);
    CHECK_EQ_U(h.frag, IP4_DF);
    CHECK_EQ_U(h.total_len, 20 + 8 + 2);
    CHECK_EQ_I(ip4_parse(fr.frames[2] + 18, fr.len[2] - 18, &h, 1), IP4_OK);
    CHECK_EQ_U(h.id, 77);
    CHECK_EQ_U(fr.len[2], 18 + 20 + 8 + 100);
}

TEST(test_pktscript_errors)
{
    static frames_t fr;
    char err[256];
    memset(&fr, 0, sizeof fr);
    CHECK_EQ_I(pktscript_run("\nudp src=1.2.3.4:1 dst=1.2.3.4 data=\"x\"\n", "a.pkt", keep, &fr, err, sizeof err), -1);
    CHECK_STR(err, "a.pkt:2:19: expected IP:PORT for 'dst'");
    CHECK_EQ_I(pktscript_run("tcp src=1.1.1.1:1 dst=2.2.2.2:2 flags=SX\n", "b", keep, &fr, err, sizeof err), -1);
    CHECK_STR(err, "b:1:33: bad TCP flags 'SX'");
    CHECK_EQ_I(pktscript_run("icmp echo src=1.1.1.1 dst=2.2.2.2 color=red\n", "c", keep, &fr, err, sizeof err),
               -1);
    CHECK_STR(err, "c:1:35: unknown key 'color'");
    CHECK_EQ_I(pktscript_run("  frobnicate\n", "d", keep, &fr, err, sizeof err), -1);
    CHECK_STR(err, "d:1:3: unknown command 'frobnicate'");
    CHECK_EQ_I(pktscript_run("raw data=\"unterminated\n", "e", keep, &fr, err, sizeof err), -1);
    CHECK_STR(err, "e:1:5: unterminated string");
    CHECK_EQ_I(pktscript_run("ip src=1.1.1.1 dst=2.2.2.2 proto=6 off=12\n", "f", keep, &fr, err, sizeof err), -1);
    CHECK_STR(err, "f:1:36: fragment offset must be a multiple of 8");
}

TEST(test_pktscript_data)
{
    uint8_t b[16];
    CHECK_EQ_I(pktscript_data("hex:00ff.10", b, sizeof b), 3);
    CHECK_EQ_U(b[1], 0xff);
    CHECK_EQ_I(pktscript_data("fill:3", b, sizeof b), 3);
    CHECK_EQ_U(b[2], 'c');
    CHECK_EQ_I(pktscript_data("zero:17", b, sizeof b), -1);
    CHECK_EQ_I(pktscript_data("\"a\\q\"", b, sizeof b), -1);
    CHECK_EQ_I(pktscript_data("hex:0", b, sizeof b), -1);
}

static char *dissect_to_string(const uint8_t *f, size_t len, int verbose)
{
    static char out[2048];
    dissect_opts_t o = {0, 0, 0};
    dissect_stats_t st;
    FILE *tmp = tmpfile();
    size_t n;
    o.verbose = verbose;
    memset(&st, 0, sizeof st);
    dissect_frame(tmp, &o, &st, 1, 1500000, f, len, len);
    rewind(tmp);
    n = fread(out, 1, sizeof out - 1, tmp);
    out[n] = '\0';
    fclose(tmp);
    return out;
}

TEST(test_dissect)
{
    static frames_t fr;
    char err[256];
    const char *script = "udp src=10.0.0.2:5000 dst=10.0.0.1:7 data=\"hi\"\n"
                         "tcp src=10.0.0.2:1 dst=10.0.0.1:2 flags=SA seq=5 ack=9 win=100 mss=1000\n"
                         "udp src=10.0.0.2:5000 dst=10.0.0.1:7 data=\"hi\" cksum=0x1234\n"
                         "ip src=10.0.0.2 dst=10.0.0.1 proto=17 id=4 mf data=fill:8\n";
    memset(&fr, 0, sizeof fr);
    CHECK_EQ_I(pktscript_run(script, "x", keep, &fr, err, sizeof err), 4);
    CHECK_STR(dissect_to_string(fr.frames[0], fr.len[0], 0), "#1 1.500000 IP 10.0.0.2.5000 > 10.0.0.1.7: UDP len 2\n");
    CHECK_STR(dissect_to_string(fr.frames[1], fr.len[1], 0),
              "#1 1.500000 IP 10.0.0.2.1 > 10.0.0.1.2: TCP [S.] seq 5 ack 9 win 100 <mss 1000> len 0\n");
    CHECK_STR(dissect_to_string(fr.frames[2], fr.len[2], 0),
              "#1 1.500000 IP 10.0.0.2.5000 > 10.0.0.1.7: UDP len 2 [bad udp cksum]\n");
    CHECK_STR(dissect_to_string(fr.frames[3], fr.len[3], 0),
              "#1 1.500000 IP 10.0.0.2 > 10.0.0.1: frag id 4 off 0 len 8 + proto UDP\n");
    CHECK(strstr(dissect_to_string(fr.frames[0], fr.len[0], 1), "    udp cksum 0x") != NULL);
    CHECK_EQ_U(dissect_classify(fr.frames[0], fr.len[0], 0), PROTO_ETH | PROTO_IP | PROTO_UDP);
    CHECK_EQ_U(dissect_proto_parse("DNS"), PROTO_DNS);
}

typedef struct {
    uint8_t f[8][1600];
    size_t len[8];
    int n;
} hostcap_t;

static void host_capture(void *ctx, vtime_t ts, const uint8_t *frame, size_t len)
{
    hostcap_t *c = ctx;
    (void)ts;
    if (c->n < 8 && len <= 1600) {
        memcpy(c->f[c->n], frame, len);
        c->len[c->n++] = len;
    }
}

static int feed(host_t *h, const char *script)
{
    static frames_t fr;
    char err[256];
    int i, n;
    memset(&fr, 0, sizeof fr);
    n = pktscript_run(script, "feed", keep, &fr, err, sizeof err);
    for (i = 0; i < n; i++)
        host_input(h, fr.frames[i], fr.len[i], fr.ts[i]);
    return n;
}

TEST(test_host)
{
    static host_t h;
    static hostcap_t cap;
    config_t cfg;
    char err[256];
    arp_pkt_t a;

    memset(&cap, 0, sizeof cap);
    host_init(&h, host_capture, &cap);
    log_init(NULL, LOG_ERROR);
    config_init(&cfg);
    CHECK_EQ_I(config_parse(&cfg, "[host]\nmac = 02:00:00:00:00:01\nip = 10.0.0.1/24\n[udp]\necho = 7\n", err,
                            sizeof err),
               0);
    CHECK_EQ_I(host_configure(&h, &cfg, err, sizeof err), 0);
    CHECK_EQ_I(feed(&h, "arp request spa=10.0.0.2 tpa=10.0.0.1\n"
                        "udp src=10.0.0.2:9 dst=10.0.0.1:7 data=\"x\"\n"
                        "udp src=10.0.0.2:9 dst=10.0.0.1:8 data=\"x\"\n"
                        "udp src=10.0.0.2:9 dst=10.0.0.9:7 data=\"x\"\n"),
               4);
    CHECK_EQ_I(cap.n, 3);
    CHECK_EQ_I(arp_parse(cap.f[0] + 14, cap.len[0] - 14, &a), ARP_OK);
    CHECK_EQ_U(a.op, ARP_OP_REPLY);
    CHECK_EQ_U(cap.f[1][14 + 9], IPP_UDP);
    CHECK_EQ_U(cap.f[2][14 + 9], IPP_ICMP);
    CHECK_EQ_U(h.st.not_for_us, 1);
    host_free(&h);
}

TEST(test_host_config_errors)
{
    static host_t h;
    config_t cfg;
    char err[256];
    host_init(&h, NULL, NULL);
    config_init(&cfg);
    config_parse(&cfg, "[host]\nmac = 02:00:00:00:00:01\nip = 10.0.0.1/24\nmtu = 9000\n", err, sizeof err);
    CHECK_EQ_I(host_configure(&h, &cfg, err, sizeof err), -1);
    CHECK_STR(err, "line 4: [host] mtu: MTU must be in 68..1500");
    host_free(&h);
    host_init(&h, NULL, NULL);
    config_init(&cfg);
    config_parse(&cfg, "[host]\nmac = 02:00:00:00:00:01\nip = 10.0.0.1/24\n[tcp]\nlisten = 80\ncolour = 1\n", err,
                 sizeof err);
    CHECK_EQ_I(host_configure(&h, &cfg, err, sizeof err), -1);
    CHECK_STR(err, "line 6: unknown key 'colour' in section [tcp]");
    host_free(&h);
}

void suite_app(void)
{
    RUN(test_config_parse);
    RUN(test_config_errors);
    RUN(test_pktscript_frames);
    RUN(test_pktscript_errors);
    RUN(test_pktscript_data);
    RUN(test_dissect);
    RUN(test_host);
    RUN(test_host_config_errors);
}
