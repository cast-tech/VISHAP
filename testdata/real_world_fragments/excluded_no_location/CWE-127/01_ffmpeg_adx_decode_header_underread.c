/*
 * Repo: FFmpeg
 * Commit: 30bce34b6719ca99ad72c62e2fba3eade71f1eae
 * CVE: none (found by Mateusz "j00ru" Jurczyk and Gynvael Coldwind)
 * Original file: libavcodec/adx.c (function avpriv_adx_decode_header)
 *
 * BEFORE (vulnerable): offset is computed from an untrusted 16-bit
 * big-endian header field (AV_RB16(buf + 2) + 4) and then buf + offset - 6
 * is read to validate the "(c)CRI" copyright tag. A small offset (0-5)
 * makes offset - 6 underflow to a negative byte offset, so memcmp reads
 * before the start of buf.
 */
#include <string.h>
#include <stdint.h>

typedef struct AVCodecContext AVCodecContext;

#define AVERROR_INVALIDDATA (-1)

static inline unsigned AV_RB16(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}

int avpriv_adx_decode_header(AVCodecContext *avctx, const uint8_t *buf,
                             int bufsize, int *header_size, int *coeff)
{
    int offset, cutoff;

    if (bufsize < 24)
        return AVERROR_INVALIDDATA;

    if (AV_RB16(buf) != 0x8000)
        return AVERROR_INVALIDDATA;
    offset = AV_RB16(buf + 2) + 4;

    /* if copyright string is within the provided data, validate it */
    if (bufsize >= offset && memcmp(buf + offset - 6, "(c)CRI", 6))
        return AVERROR_INVALIDDATA;

    (void)cutoff; (void)header_size; (void)coeff;
    return 0;
}
