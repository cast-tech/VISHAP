/*
 * Source: FFmpeg
 * Commit: b895e29941f06ec7c96a8a0a5036cc11274fdb51
 * CVE: none
 * Original file: libavcodec/dvdsubdec.c (BEFORE / vulnerable
 * append_to_cached_buf() / dvdsub_decode())
 *
 * Bug: dvdsub_decode() could call append_to_cached_buf() twice per packet;
 * the second call passed ctx->buf itself as the source `buf` argument.
 * Inside append_to_cached_buf(), `ctx->buf = av_realloc(ctx->buf, ...)`
 * could move/free the old block, after which
 * `memcpy(ctx->buf + ctx->buf_size, buf, buf_size)` read from `buf` -- the
 * caller's alias to the OLD, now-freed/moved allocation.
 */
#include <string.h>
#include <stdlib.h>

typedef struct DVDSubContext {
    unsigned char *buf;
    int buf_size;
} DVDSubContext;

typedef struct AVCodecContext {
    DVDSubContext *priv_data;
} AVCodecContext;

int append_to_cached_buf(AVCodecContext *avctx,
                          const unsigned char *buf, int buf_size)
{
    DVDSubContext *ctx = avctx->priv_data;

    if (ctx->buf_size > 0xffff - buf_size) {
        free(ctx->buf);
        ctx->buf = NULL;
        return -1; /* AVERROR_INVALIDDATA */
    }
    ctx->buf = realloc(ctx->buf, ctx->buf_size + buf_size); /* may move/free old block */
    if (!ctx->buf)
        return -12; /* AVERROR(ENOMEM) */
    memcpy(ctx->buf + ctx->buf_size, buf, buf_size); /* UAF if buf aliased old ctx->buf */
    ctx->buf_size += buf_size;
    return 0;
}

int dvdsub_decode_fragment(AVCodecContext *avctx, const unsigned char *pkt, int pkt_size)
{
    DVDSubContext *ctx = avctx->priv_data;
    int ret = append_to_cached_buf(avctx, pkt, pkt_size);

    if (ret < 0)
        return ret;

    /* Second call in the same packet passes ctx->buf itself as source,
       reproducing the historical double-call-per-packet trigger. */
    return append_to_cached_buf(avctx, ctx->buf, ctx->buf_size);
}
