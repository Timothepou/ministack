#include "cksum.h"

static uint32_t tail_word(const void *data, size_t len)
{
    const signed char *last = (const signed char *)data + len - 1;
    return (uint32_t)*last << 8;
}

uint32_t cksum_add(uint32_t sum, const void *data, size_t len)
{
    const uint8_t *p = data;
    size_t i;

    for (i = 0; i + 1 < len; i += 2)
        sum += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (len & 1)
        sum += tail_word(data, len);
    return sum;
}

uint16_t cksum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t cksum(const void *data, size_t len)
{
    return cksum_fold(cksum_add(0, data, len));
}

uint32_t cksum_pseudo(ip4_t src, ip4_t dst, uint8_t proto, uint16_t len)
{
    uint32_t sum = 0;
    sum += src >> 16;
    sum += src & 0xffff;
    sum += dst >> 16;
    sum += dst & 0xffff;
    sum += proto;
    sum += len;
    return sum;
}

uint16_t cksum_l4(ip4_t src, ip4_t dst, uint8_t proto, const void *seg, size_t len)
{
    return cksum_fold(cksum_add(cksum_pseudo(src, dst, proto, (uint16_t)len), seg, len));
}
