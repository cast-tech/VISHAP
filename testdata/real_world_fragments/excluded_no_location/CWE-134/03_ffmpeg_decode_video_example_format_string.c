/*
 * Repo: FFmpeg
 * Commit: 7182fbc47182c613331b254cc57f5ae9a41c8269
 * CVE: none (Fixes: CID1404843)
 * Original file: doc/examples/decode_video.c (function decode_write_frame)
 *
 * BEFORE (vulnerable) snippet: user-supplied outfilename command-line
 * argument is passed directly as the format string to snprintf().
 */

typedef struct AVCodecContext AVCodecContext;
typedef struct AVPacket AVPacket;
typedef struct AVFrame {
    unsigned char *data[4];
    int linesize[4];
    int width;
    int height;
} AVFrame;

void pgm_save(unsigned char *buf, int wrap, int xsize, int ysize, char *filename);

static int decode_write_frame(const char *outfilename, AVCodecContext *avctx,
                              AVFrame *frame, int *frame_count, AVPacket *pkt, int last)
{
    int len, got_frame = 1;
    char buf[1024];

    if (got_frame) {
        printf("Saving %sframe %3d\n", last ? "last " : "", *frame_count);
        fflush(stdout);

        /* the picture is allocated by the decoder, no need to free it */
        snprintf(buf, sizeof(buf), outfilename, *frame_count);
        pgm_save(frame->data[0], frame->linesize[0],
                 frame->width, frame->height, buf);
        (*frame_count)++;
    }
    return 0;
}
