/*
 * Repo: FFmpeg
 * Commit: ac507eac6382f49e89e67748a76c8ba7f86bc52f
 * CVE: none
 * Original file: libavcodec/lzf.c (function ff_lzf_uncompress)
 *
 * BEFORE (vulnerable): every buffer growth reallocates the output buffer to
 * exactly hold the bytes produced so far, with no extra padding. Downstream
 * SIMD-friendly readers of this buffer read a few bytes past the logical end
 * for performance, which runs past the end of the heap allocation because it
 * was never padded.
 */
#include <stdlib.h>
#include <stdint.h>

#define LZF_LITERAL_MAX 32

static int lzf_realloc(uint8_t **buf, int len, int *allocated_size)
{
    uint8_t *tmp = realloc(*buf, len);
    if (!tmp)
        return -1;
    *buf = tmp;
    *allocated_size = len;
    return 0;
}

/* Reconstructed core of ff_lzf_uncompress()'s growth loop; the surrounding
 * literal/back-reference decode loop is elided (not part of the bug). */
int ff_lzf_uncompress(uint8_t **buf, int *allocated_size, int *size,
                       int s, int l, int len)
{
    int ret;
    uint8_t *p;

    if (s < LZF_LITERAL_MAX) {
        s++;
        if (s > *allocated_size - len) {
            ret = lzf_realloc(buf, len + s, allocated_size);
            if (ret < 0)
                return ret;
            p = *buf + len;
        }
    } else {
        if (l > *allocated_size - len) {
            ret = lzf_realloc(buf, len + l, allocated_size);
            if (ret < 0)
                return ret;
            p = *buf + len;
        }
    }

    *size = len;

    return 0;
}
