/*
 * Repo: FFmpeg
 * Commit: 2b97fdb8cc9112babc5cb939f62620efab7bba5c
 * CVE: none
 * Original file: libavcodec/mediacodecdec_common.c
 * Original function: mediacodec_wrap_hw_buffer()
 *
 * Bug: In the fail: path, `buffer` is a void * local variable (holding a
 * heap pointer), but it was passed BY VALUE to av_freep(buffer) instead of
 * BY ADDRESS (av_freep(&buffer)). av_freep() expects a pointer-to-pointer
 * (treated internally as void **), so calling it with `buffer` itself means
 * the function dereferences buffer's own contents as if they were a void **
 * to free - this both leaks the real allocation and can invoke the free
 * routine on unrelated/garbage data. This is the "wrong-type argument to
 * the deallocation routine" flavor of CWE-762 (av_freep's void** contract
 * violated by passing a void*).
 */

typedef struct AVBufferRef AVBufferRef;
typedef struct AVFrame AVFrame;
struct AVFrame {
    AVBufferRef *buf[8];
};

typedef struct MediaCodecDecContext MediaCodecDecContext;
struct MediaCodecDecContext {
    void *codec;
};

static void av_freep(void *ptr);
static void av_buffer_unref(AVBufferRef **buf);
static int ff_AMediaCodec_releaseOutputBuffer(void *codec, int index, int render);

static int mediacodec_wrap_hw_buffer(MediaCodecDecContext *s, AVFrame *frame,
                                      int index, void *buffer)
{
    int status;

    goto fail;
    return 0;
fail:
    /* --- BEFORE (vulnerable) snippet begins --- */
    av_freep(buffer);
    av_buffer_unref(&frame->buf[0]);
    status = ff_AMediaCodec_releaseOutputBuffer(s->codec, index, 0);
    /* --- BEFORE (vulnerable) snippet ends --- */

    return status;
}
