/*
 * Repo: FFmpeg
 * Commit: e39140d9d30b5589fbbb61b6655a9767143fe397
 * CVE: none
 * Original file: libavcodec/utils.c (function ff_color_frame)
 *
 * BEFORE (vulnerable) snippet: for >=9-bit chroma planes, bytes can
 * legitimately be 1 for narrow subsampled chroma planes; "bytes - 2"
 * underflows to -1, which becomes a huge size_t length in
 * av_memcpy_backptr().
 */

#include <stdint.h>

typedef struct AVFrameStub {
    int width;
    int height;
    int linesize[4];
} AVFrameStub;

typedef struct AVComponentDescriptor {
    int depth;
} AVComponentDescriptor;

typedef struct AVPixFmtDescriptor {
    AVComponentDescriptor comp[4];
    int log2_chroma_w;
    int log2_chroma_h;
} AVPixFmtDescriptor;

#define AV_CEIL_RSHIFT(a,b) (-((-(a)) >> (b)))

void av_memcpy_backptr(uint8_t *dst, int back, int cnt);

void ff_color_frame_fragment(AVFrameStub *frame, AVPixFmtDescriptor *desc,
                              uint8_t *dst, const int *c, int p, int is_chroma)
{
    int bytes  = is_chroma ? AV_CEIL_RSHIFT(frame->width,  desc->log2_chroma_w) : frame->width;
    int height = is_chroma ? AV_CEIL_RSHIFT(frame->height, desc->log2_chroma_h) : frame->height;
    (void)height;
    if (desc->comp[0].depth >= 9) {
        ((uint16_t*)dst)[0] = c[p];
        av_memcpy_backptr(dst + 2, 2, bytes - 2);
        dst += frame->linesize[p];
    }
}
