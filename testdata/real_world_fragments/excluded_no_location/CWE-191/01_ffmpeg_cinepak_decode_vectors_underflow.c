/*
 * Repo: FFmpeg
 * Commit: 96357894ff9ac019edced85d51cf4a509c12116c
 * CVE: none (found by Mateusz "j00ru" Jurczyk and Gynvael Coldwind)
 * Original file: libavcodec/cinepak.c (function cinepak_decode_vectors)
 *
 * BEFORE (vulnerable) snippet: x, y loop variables declared unsigned int.
 * y * s->frame->linesize[0] implicitly converts the (possibly negative)
 * signed linesize to a huge unsigned value before multiplying -> unsigned
 * wraparound producing a wildly incorrect pointer offset.
 */

#include <stdint.h>

typedef struct AVFrameStub {
    unsigned char *data[4];
    int linesize[4];
} AVFrameStub;

typedef struct CinepakContext {
    AVFrameStub *frame;
    int palette_video;
} CinepakContext;

typedef struct cvid_strip {
    unsigned int x1, y1, y2;
} cvid_strip;

static int cinepak_decode_vectors(CinepakContext *s, cvid_strip *strip,
                                   int chunk_id, int size, const uint8_t *data)
{
    const uint8_t   *eod = (data + size);
    uint32_t         flag, mask;
    uint8_t         *cb0, *cb1, *cb2, *cb3;
    unsigned int     x, y;
    char            *ip0, *ip1, *ip2, *ip3;

    flag = 0;
    mask = 0;

    for (y=strip->y1; y < strip->y2; y+=4) {

/* take care of y dimension not being multiple of 4, such streams exist */
        ip0 = ip1 = ip2 = ip3 = (char *)s->frame->data[0] +
          (s->palette_video?strip->x1:strip->x1*3) + (y * s->frame->linesize[0]);
    }
    return 0;
}
