/* util, opt, buf, addr, cksum, clock, pcap */
#include <stdlib.h>
#include <string.h>

#include "addr.h"
#include "buf.h"
#include "cksum.h"
#include "clock.h"
#include "minitest.h"
#include "opt.h"
#include "pcap.h"
#include "util.h"

TEST(test_parse_u32)
{
    uint32_t v = 0;
    CHECK_EQ_I(parse_u32("0", &v), 0);
    CHECK_EQ_U(v, 0);
    CHECK_EQ_I(parse_u32("4294967295", &v), 0);
    CHECK_EQ_U(v, 4294967295u);
    CHECK_EQ_I(parse_u32("0xFFff", &v), 0);
    CHECK_EQ_U(v, 0xffff);
    CHECK_EQ_I(parse_u32("4294967296", &v), -1);
    CHECK_EQ_I(parse_u32("", &v), -1);
    CHECK_EQ_I(parse_u32("0x", &v), -1);
    CHECK_EQ_I(parse_u32("12a", &v), -1);
    CHECK_EQ_I(parse_u32("-1", &v), -1);
}

TEST(test_parse_time)
{
    uint64_t us = 0;
    char buf[32];
    CHECK_EQ_I(parse_time("1.5", &us), 0);
    CHECK_EQ_U(us, 1500000);
    CHECK_EQ_I(parse_time("0.000001", &us), 0);
    CHECK_EQ_U(us, 1);
    CHECK_EQ_I(parse_time("12", &us), 0);
    CHECK_EQ_U(us, 12000000);
    CHECK_EQ_I(parse_time("1.", &us), -1);
    CHECK_EQ_I(parse_time(".5", &us), -1);
    CHECK_EQ_I(parse_time("1.1234567", &us), -1);
    format_time(3000042, buf, sizeof buf);
    CHECK_STR(buf, "3.000042");
}

TEST(test_strings)
{
    char s[] = "  \t hello world \n";
    char d[4];
    CHECK_STR(str_trim(s), "hello world");
    CHECK(str_ieq("ABC", "abc"));
    CHECK(!str_ieq("abc", "abcd"));
    CHECK(str_startswith("hex:00", "hex:"));
    CHECK_EQ_U(str_copy(d, "abcdef", sizeof d), 6);
    CHECK_STR(d, "abc");
}

TEST(test_opt)
{
    char *argv[] = {"prog", "-vx", "-o", "out", "-cfile", "--", "-z", NULL};
    opt_t o;
    opt_init(&o, 7, argv);
    CHECK_EQ_I(opt_next(&o, "vxo:c:"), 'v');
    CHECK_EQ_I(opt_next(&o, "vxo:c:"), 'x');
    CHECK_EQ_I(opt_next(&o, "vxo:c:"), 'o');
    CHECK_STR(o.arg, "out");
    CHECK_EQ_I(opt_next(&o, "vxo:c:"), 'c');
    CHECK_STR(o.arg, "file");
    CHECK_EQ_I(opt_next(&o, "vxo:c:"), -1);
    CHECK_STR(argv[o.ind], "-z");
}

TEST(test_opt_errors)
{
    char *argv[] = {"prog", "-q", "-o", NULL};
    opt_t o;
    opt_init(&o, 3, argv);
    CHECK_EQ_I(opt_next(&o, "o:"), '?');
    CHECK_EQ_I(o.opt, 'q');
    CHECK_EQ_I(opt_next(&o, "o:"), ':');
}

TEST(test_buf_endian)
{
    uint8_t b[4];
    put_be32(b, 0xc0a80101u);
    CHECK_EQ_U(b[0], 0xc0);
    CHECK_EQ_U(get_be32(b), 0xc0a80101u);
    CHECK_EQ_U(get_le32(b), 0x0101a8c0u);
    put_le16(b, 0x1234);
    CHECK_EQ_U(get_be16(b), 0x3412);
}

TEST(test_rbuf_wbuf)
{
    uint8_t data[8];
    rbuf_t r;
    wbuf_t w;
    wb_init(&w, data, sizeof data);
    wb_be16(&w, 0xabcd);
    wb_be32(&w, 0x01020304);
    wb_u8(&w, 9);
    CHECK_EQ_I(w.err, 0);
    wb_be16(&w, 1);
    CHECK_EQ_I(w.err, 1);
    CHECK_EQ_U(w.len, 7);
    rb_init(&r, data, 7);
    CHECK_EQ_U(rb_be16(&r), 0xabcd);
    CHECK_EQ_U(rb_be32(&r), 0x01020304);
    CHECK_EQ_U(rb_left(&r), 1);
    CHECK_EQ_U(rb_be16(&r), 0);
    CHECK_EQ_I(r.err, 1);
    CHECK(rb_take(&r, 1) == NULL);
}

TEST(test_bytes)
{
    bytes_t v;
    int i;
    bytes_init(&v);
    for (i = 0; i < 200; i++)
        bytes_push(&v, (uint8_t)i);
    bytes_append(&v, "xyz", 3);
    CHECK_EQ_U(v.len, 203);
    bytes_consume(&v, 199);
    CHECK_EQ_U(v.len, 4);
    CHECK_EQ_U(v.data[0], 199);
    CHECK_EQ_U(v.data[3], 'z');
    bytes_consume(&v, 10);
    CHECK_EQ_U(v.len, 0);
    bytes_free(&v);
}

TEST(test_mac)
{
    mac_t m;
    char s[MAC_STRLEN];
    CHECK_EQ_I(mac_parse("02:00:5E:10:aa:FF", &m), 0);
    mac_format(&m, s);
    CHECK_STR(s, "02:00:5e:10:aa:ff");
    CHECK_EQ_I(mac_parse("02-00-5e-10-aa-ff", &m), 0);
    CHECK_EQ_I(mac_parse("02:00-5e:10:aa:ff", &m), -1);
    CHECK_EQ_I(mac_parse("02:00:5e:10:aa", &m), -1);
    CHECK_EQ_I(mac_parse("02:00:5e:10:aa:ff:00", &m), -1);
    CHECK(mac_is_broadcast(&MAC_BROADCAST));
    CHECK(mac_is_multicast(&MAC_BROADCAST));
}

TEST(test_ipv4_addr)
{
    ip4_t a;
    int len;
    char s[IP4_STRLEN];
    CHECK_EQ_I(ip4_aton("192.168.1.254", &a), 0);
    CHECK_EQ_U(a, 0xc0a801feu);
    ip4_format(a, s);
    CHECK_STR(s, "192.168.1.254");
    CHECK_EQ_I(ip4_aton("256.1.1.1", &a), -1);
    CHECK_EQ_I(ip4_aton("1.2.3", &a), -1);
    CHECK_EQ_I(ip4_aton("1.2.3.4.", &a), -1);
    CHECK_EQ_I(ip4_aton("1.2.3.0004", &a), -1);
    CHECK_EQ_I(cidr_parse("10.1.0.0/16", &a, &len), 0);
    CHECK_EQ_I(len, 16);
    CHECK_EQ_I(cidr_parse("10.1.0.0", &a, &len), 0);
    CHECK_EQ_I(len, 32);
    CHECK_EQ_I(cidr_parse("10.1.0.0/33", &a, &len), -1);
    CHECK_EQ_I(cidr_parse("10.1.0.0/", &a, &len), -1);
    CHECK_EQ_U(ip4_netmask(0), 0);
    CHECK_EQ_U(ip4_netmask(20), 0xfffff000u);
    CHECK_EQ_U(ip4_netmask(32), 0xffffffffu);
    CHECK(ip4_in_prefix(0x0a010203, 0x0a000000, 8));
    CHECK(!ip4_in_prefix(0x0b010203, 0x0a000000, 8));
    CHECK_EQ_I(ip4_mask_len(0xffffff00u), 24);
    CHECK_EQ_I(ip4_mask_len(0xff00ff00u), -1);
    CHECK_STR(ip4_kind(0xe0000001u), "multicast");
    CHECK_STR(ip4_kind(0x7f000001u), "loopback");
}

TEST(test_cksum_rfc1071)
{
    /* exemple de la RFC 1071 : somme 0xddf2, complément 0x220d */
    const uint8_t d[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    uint8_t hdr[20] = {0x45, 0, 0, 0x54, 0, 0, 0x40, 0, 0x40, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1};
    CHECK_EQ_U(cksum(d, sizeof d), 0x220d);
    put_be16(hdr + 10, cksum(hdr, sizeof hdr));
    CHECK_EQ_U(cksum(hdr, sizeof hdr), 0);
}

TEST(test_cksum_odd)
{
    const uint8_t d[] = {0x12, 0x34, 0x56};
    /* 0x1234 + 0x5600 = 0x6834 */
    CHECK_EQ_U(cksum(d, sizeof d), (uint16_t)~0x6834);
    CHECK_EQ_U(cksum_fold(cksum_pseudo(0x0a000001, 0x0a000002, 17, 8)), (uint16_t)~(0x0a00 * 2 + 1 + 2 + 17 + 8));
}

TEST(test_clock)
{
    clock_reset();
    clock_set(VT_SEC(2));
    clock_set(VT_SEC(1));
    CHECK_EQ_U(clock_now(), 2000000);
}

static const char *tmp_path(void)
{
    static char path[512];
    const char *dir = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/ministack_test.pcap", dir && *dir ? dir : "/tmp");
    return path;
}

TEST(test_pcap_roundtrip)
{
    pcap_writer_t w;
    pcap_reader_t r;
    pcap_pkt_t p;
    uint8_t frame[100];
    int i;

    for (i = 0; i < 100; i++)
        frame[i] = (uint8_t)i;
    CHECK_EQ_I(pcap_open_write(&w, tmp_path(), 64, PCAP_LINKTYPE_ETHERNET), PCAP_OK);
    CHECK_EQ_I(pcap_write(&w, 1, 500, frame, 60), PCAP_OK);
    CHECK_EQ_I(pcap_write(&w, 2, 0, frame, 100), PCAP_OK);
    CHECK_EQ_I(pcap_close_write(&w), PCAP_OK);
    CHECK_EQ_I(pcap_open_read(&r, tmp_path()), PCAP_OK);
    CHECK_EQ_U(r.snaplen, 64);
    CHECK_EQ_I(r.swapped, 0);
    CHECK_EQ_I(pcap_next(&r, &p), 1);
    CHECK_EQ_U(p.ts_usec, 500);
    CHECK_EQ_U(p.caplen, 60);
    CHECK_EQ_I(pcap_next(&r, &p), 1);
    CHECK_EQ_U(p.caplen, 64);
    CHECK_EQ_U(p.origlen, 100);
    CHECK_EQ_U(p.data[63], 63);
    CHECK_EQ_I(pcap_next(&r, &p), 0);
    pcap_close_read(&r);
    remove(tmp_path());
}

TEST(test_pcap_errors)
{
    pcap_reader_t r;
    FILE *f;
    const uint8_t bad[24] = {1, 2, 3, 4};
    const uint8_t be_hdr[24] = {0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 1};
    const uint8_t rec[10] = {0, 0, 0, 1, 0, 0, 0, 2, 0, 0};

    CHECK_EQ_I(pcap_open_read(&r, "/nonexistent/x.pcap"), PCAP_EOPEN);
    f = fopen(tmp_path(), "wb");
    fwrite(bad, 1, 10, f);
    fclose(f);
    CHECK_EQ_I(pcap_open_read(&r, tmp_path()), PCAP_ESHORT);
    f = fopen(tmp_path(), "wb");
    fwrite(bad, 1, sizeof bad, f);
    fclose(f);
    CHECK_EQ_I(pcap_open_read(&r, tmp_path()), PCAP_EMAGIC);
    f = fopen(tmp_path(), "wb");
    fwrite(be_hdr, 1, sizeof be_hdr, f);
    fwrite(rec, 1, sizeof rec, f);
    fclose(f);
    CHECK_EQ_I(pcap_open_read(&r, tmp_path()), PCAP_OK);
    CHECK_EQ_I(r.swapped, 1);
    CHECK_EQ_U(r.snaplen, 65535);
    CHECK_EQ_U(r.linktype, 1);
    {
        pcap_pkt_t p;
        CHECK_EQ_I(pcap_next(&r, &p), PCAP_ETRUNC);
    }
    pcap_close_read(&r);
    remove(tmp_path());
    CHECK_STR(pcap_strerror(PCAP_EMAGIC), "bad magic number");
}

void suite_base(void)
{
    RUN(test_parse_u32);
    RUN(test_parse_time);
    RUN(test_strings);
    RUN(test_opt);
    RUN(test_opt_errors);
    RUN(test_buf_endian);
    RUN(test_rbuf_wbuf);
    RUN(test_bytes);
    RUN(test_mac);
    RUN(test_ipv4_addr);
    RUN(test_cksum_rfc1071);
    RUN(test_cksum_odd);
    RUN(test_clock);
    RUN(test_pcap_roundtrip);
    RUN(test_pcap_errors);
}
