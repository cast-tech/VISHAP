/*
 * Repo: FFmpeg
 * Commit: af8d5aab74c1fac2280e1a0b1e52c09b7e92e8b1
 * CVE: none
 * Original file: libavformat/webm_chunk.c
 * Original function: chunk_end()
 *
 * Bug: If the first packet of an audio stream did not have PTS==0, no chunk
 * was started before a packet was handed to the underlying Matroska/WebM
 * muxer - meaning oc->pb (its AVIOContext) was NULL when the muxer tried to
 * write through it, dereferencing a NULL AVIOContext.
 *
 * NOTE: the source markdown for this example shows the BEFORE function only
 * as a fragment with "..." elisions (the local `pb` variable's own
 * declaration/assignment from oc->pb is never shown). This reconstruction
 * fills in the minimal plausible surrounding code (a `pb = oc->pb;` local,
 * a buffer/buffer_size pair) needed to close the function, while preserving
 * the exact buggy core verbatim: `oc->oformat->write_packet(oc, NULL)` and
 * `avio_close_dyn_buf(oc->pb, &buffer)` are both called unconditionally,
 * with no `if (!oc->pb) return 0;` guard beforehand.
 */

typedef struct AVIOContext AVIOContext;

typedef struct AVFormatContext AVFormatContext;
typedef struct AVOutputFormat AVOutputFormat;
struct AVOutputFormat {
    int (*write_packet)(AVFormatContext *, void *);
};
struct AVFormatContext {
    void *priv_data;
    AVIOContext *pb;
    AVOutputFormat *oformat;
};

typedef struct WebMChunkContext WebMChunkContext;
struct WebMChunkContext {
    AVFormatContext *avf;
    int chunk_start_index;
    int chunk_index;
};

static int chunk_end(AVFormatContext *s)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    WebMChunkContext *wc = s->priv_data;
    AVFormatContext *oc = wc->avf;
    AVIOContext *pb = oc->pb;
    unsigned char *buffer;
    int buffer_size;

    if (wc->chunk_start_index == wc->chunk_index)
        return 0;
    /* Flush the cluster in WebM muxer. */
    oc->oformat->write_packet(oc, 0);
    buffer_size = avio_close_dyn_buf(oc->pb, &buffer);
    avio_write(pb, buffer, buffer_size);
    ff_format_io_close(s, &pb);
    oc->pb = 0;
fail:
    /* --- BEFORE (vulnerable) snippet ends --- */
    return 0;
}
