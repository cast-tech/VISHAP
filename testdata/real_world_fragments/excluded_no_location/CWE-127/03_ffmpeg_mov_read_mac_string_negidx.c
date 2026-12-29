/*
 * Repo: FFmpeg
 * Commit: 46191a2da16f751e53d93646ae1388d421d12bee
 * CVE: none (Bug-Id: 1000, found by Kamil Frankowicz)
 * Original file: libavformat/mov.c (function mov_read_mac_string)
 *
 * BEFORE (vulnerable): when c < 0x80 but the output buffer is already full
 * (p >= end), execution falls into the else branch and indexes
 * mac_to_unicode[c - 0x80] with c < 0x80, i.e. a NEGATIVE array index,
 * reading memory before the mac_to_unicode table.
 */
#include <stdint.h>

typedef struct MOVContext MOVContext;
typedef struct AVIOContext AVIOContext;

/* Mac-Roman upper half (0x80-0xFF) -> Unicode code point table; real size
 * is 128 entries, matching the codebase this bug was found in. */
static const uint16_t mac_to_unicode[128] = { 0 };

uint8_t avio_r8(AVIOContext *pb);

#define PUT_UTF8(val, tmp, put) \
    do { tmp = (uint8_t)(val); put } while (0)

static int mov_read_mac_string(MOVContext *c, AVIOContext *pb, int len,
                               char *dst, int dstlen)
{
    char *p = dst;
    char *end = dst+dstlen-1;
    int i;

    for (i = 0; i < len; i++) {
        uint8_t t, c = avio_r8(pb);
        if (c < 0x80 && p < end)
            *p++ = c;
        else
            PUT_UTF8(mac_to_unicode[c-0x80], t, if (p < end) *p++ = t;);
    }
    *p = 0;
    return p - dst;
}
