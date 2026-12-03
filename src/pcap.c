#include "pcap.h"

#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "util.h"

#define MAGIC_USEC 0xa1b2c3d4u
#define MAGIC_NSEC 0xa1b23c4du

struct pcap_file_hdr {
    uint32_t magic;
    uint16_t ver_major;
    uint16_t ver_minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t linktype;
};

static uint32_t bswap32(uint32_t v)
{
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}

static uint16_t bswap16(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

int pcap_open_read(pcap_reader_t *r, const char *path)
{
    uint8_t raw[24];
    const struct pcap_file_hdr *h;
    uint32_t magic;

    memset(r, 0, sizeof *r);
    r->f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!r->f)
        return PCAP_EOPEN;
    if (fread(raw, 1, sizeof raw, r->f) != sizeof raw) {
        pcap_close_read(r);
        return PCAP_ESHORT;
    }
    h = (const struct pcap_file_hdr *)raw;
    magic = h->magic;
    if (magic == MAGIC_USEC || magic == MAGIC_NSEC) {
        r->swapped = 0;
    } else if (bswap32(magic) == MAGIC_USEC || bswap32(magic) == MAGIC_NSEC) {
        r->swapped = 1;
        magic = bswap32(magic);
    } else {
        pcap_close_read(r);
        return PCAP_EMAGIC;
    }
    r->nsec = magic == MAGIC_NSEC;
    r->ver_major = r->swapped ? bswap16(h->ver_major) : h->ver_major;
    r->ver_minor = r->swapped ? bswap16(h->ver_minor) : h->ver_minor;
    r->snaplen = r->swapped ? bswap32(h->snaplen) : h->snaplen;
    r->linktype = r->swapped ? bswap32(h->linktype) : h->linktype;
    if (r->ver_major != 2) {
        pcap_close_read(r);
        return PCAP_EVERSION;
    }
    return PCAP_OK;
}

int pcap_next(pcap_reader_t *r, pcap_pkt_t *pkt)
{
    uint8_t rec[16];
    size_t got = fread(rec, 1, sizeof rec, r->f);

    if (got == 0)
        return 0;
    if (got != sizeof rec)
        return PCAP_ETRUNC;
    if (r->swapped) {
        pkt->ts_sec = get_be32(rec);
        pkt->ts_usec = get_be32(rec + 4);
        pkt->caplen = get_be32(rec + 8);
        pkt->origlen = get_be32(rec + 12);
    } else {
        pkt->ts_sec = get_le32(rec);
        pkt->ts_usec = get_le32(rec + 4);
        pkt->caplen = get_le32(rec + 8);
        pkt->origlen = get_le32(rec + 12);
    }
    if (r->nsec)
        pkt->ts_usec /= 1000;
    if (pkt->caplen > PCAP_MAX_RECORD)
        return PCAP_ETOOBIG;
    if (pkt->caplen > r->bufcap) {
        r->bufcap = pkt->caplen;
        r->buf = xrealloc(r->buf, r->bufcap);
    }
    if (fread(r->buf, 1, pkt->caplen, r->f) != pkt->caplen)
        return PCAP_ETRUNC;
    pkt->data = r->buf;
    r->count++;
    return 1;
}

void pcap_close_read(pcap_reader_t *r)
{
    if (r->f && r->f != stdin)
        fclose(r->f);
    r->f = NULL;
    free(r->buf);
    r->buf = NULL;
    r->bufcap = 0;
}

int pcap_open_write(pcap_writer_t *w, const char *path, uint32_t snaplen, uint32_t linktype)
{
    uint8_t hdr[24];

    w->count = 0;
    w->snaplen = snaplen;
    w->f = strcmp(path, "-") == 0 ? stdout : fopen(path, "wb");
    if (!w->f)
        return PCAP_EOPEN;
    put_le32(hdr, MAGIC_USEC);
    put_le16(hdr + 4, 2);
    put_le16(hdr + 6, 4);
    put_le32(hdr + 8, 0);
    put_le32(hdr + 12, 0);
    put_le32(hdr + 16, snaplen);
    put_le32(hdr + 20, linktype);
    if (fwrite(hdr, 1, sizeof hdr, w->f) != sizeof hdr)
        return PCAP_EWRITE;
    return PCAP_OK;
}

int pcap_write(pcap_writer_t *w, uint32_t sec, uint32_t usec, const uint8_t *data, size_t len)
{
    uint8_t rec[16];
    uint32_t cap = (uint32_t)len;

    if (cap > w->snaplen)
        cap = w->snaplen;
    put_le32(rec, sec);
    put_le32(rec + 4, usec);
    put_le32(rec + 8, cap);
    put_le32(rec + 12, (uint32_t)len);
    if (fwrite(rec, 1, sizeof rec, w->f) != sizeof rec || fwrite(data, 1, cap, w->f) != cap)
        return PCAP_EWRITE;
    w->count++;
    return PCAP_OK;
}

int pcap_close_write(pcap_writer_t *w)
{
    int rc = PCAP_OK;
    if (!w->f)
        return rc;
    if (w->f == stdout) {
        if (fflush(stdout) != 0)
            rc = PCAP_EWRITE;
    } else if (fclose(w->f) != 0) {
        rc = PCAP_EWRITE;
    }
    w->f = NULL;
    return rc;
}

const char *pcap_strerror(int err)
{
    switch (err) {
    case PCAP_OK:
        return "success";
    case PCAP_EOPEN:
        return "cannot open file";
    case PCAP_EMAGIC:
        return "bad magic number";
    case PCAP_ESHORT:
        return "file header too short";
    case PCAP_ETRUNC:
        return "truncated packet record";
    case PCAP_ETOOBIG:
        return "packet record too large";
    case PCAP_EWRITE:
        return "write error";
    case PCAP_EVERSION:
        return "unsupported version";
    default:
        return "unknown error";
    }
}

const char *pcap_linktype_name(uint32_t lt)
{
    switch (lt) {
    case PCAP_LINKTYPE_ETHERNET:
        return "EN10MB";
    case PCAP_LINKTYPE_RAW:
        return "RAW";
    default:
        return "unknown";
    }
}
