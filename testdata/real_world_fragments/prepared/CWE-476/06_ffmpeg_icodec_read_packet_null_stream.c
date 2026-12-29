/*
 * Repo: FFmpeg
 * Commit: b71283c68fc7a4c867cd49b1280298bb9f87e58e
 * CVE: none (found by OSS-Fuzz)
 * Original file: libavformat/icodec.c
 * Original function: read_packet()
 *
 * Bug: `st = s->streams[0]` was evaluated at declaration time, before the
 * `ico->current_image >= ico->nb_images` bounds check. When the ICO demuxer
 * produced zero streams (crafted/truncated ICO), s->streams[0] was itself
 * invalid/NULL and dereferencing it later crashed.
 *
 * Trailing body after the extracted snippet (not shown in the source
 * markdown) is filled in minimally just to close the function.
 */

typedef struct AVIOContext AVIOContext;
typedef struct AVStream AVStream;
typedef struct AVPacket AVPacket;
typedef struct IcoImage IcoImage;

typedef struct IcoDemuxContext IcoDemuxContext;
struct IcoDemuxContext {
    int current_image;
    int nb_images;
    IcoImage *images;
};

typedef struct AVFormatContext AVFormatContext;
struct AVFormatContext {
    void *priv_data;
    AVIOContext *pb;
    AVStream **streams;
};

static int read_packet(AVFormatContext *s, AVPacket *pkt)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    IcoDemuxContext *ico = s->priv_data;
    IcoImage *image;
    AVIOContext *pb = s->pb;
    AVStream *st = s->streams[0];
    int ret;

    if (ico->current_image >= ico->nb_images)
        return -1; /* AVERROR(EIO) */

    image = &ico->images[ico->current_image];
    /* --- BEFORE (vulnerable) snippet ends --- */

    (void)pb;
    (void)st;
    (void)image;
    ret = 0;
    return ret;
}
