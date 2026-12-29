/*
 * Repo: FFmpeg
 * Commit: 6a89b41d9780
 * CVE: CVE-2011-3940
 * Original file: libavformat/nsvdec.c
 * Original function: nsv_read_chunk()
 *
 * Bug: the NSV demuxer maps its (up to two) streams into st[] and then uses
 * st[NSV_ST_VIDEO] / st[NSV_ST_AUDIO] whenever the chunk has video/audio data. The
 * mapping tests s->streams[0] / s->streams[1] instead of s->nb_streams, so it reads
 * past an empty streams array, and the "&& st[...]" guards on the data branches were
 * commented out, so a chunk with data but no matching stream dereferences NULL.
 *
 * Minimal standalone extraction of the mapping and the two data branches.
 */
#include <stdlib.h>

#define NSV_ST_VIDEO 0
#define NSV_ST_AUDIO 1

typedef struct AVStream {
    int id;
    int index;
    void *priv_data;
} AVStream;

typedef struct AVFormatContext {
    AVStream **streams;
    unsigned int nb_streams;
} AVFormatContext;

typedef struct NSVStream {
    int frame_offset;
} NSVStream;

static int nsv_read_chunk_old(AVFormatContext *s, int vsize, int asize)
{
    AVStream *st[2] = { NULL, NULL };
    NSVStream *nst;
    int dts = 0;

    /* --- BEFORE (vulnerable) snippet begins --- */
    /* map back streams to v,a */
    if (s->streams[0])
        st[s->streams[0]->id] = s->streams[0];
    if (s->streams[1])
        st[s->streams[1]->id] = s->streams[1];

    if (vsize/* && st[NSV_ST_VIDEO]*/) {
        nst = st[NSV_ST_VIDEO]->priv_data;
        dts = nst->frame_offset;
    }
    if (asize/*st[NSV_ST_AUDIO]*/) {
        nst = st[NSV_ST_AUDIO]->priv_data;
        dts += nst->frame_offset;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
    return dts;
}

int reproduce_bug(void)
{
    AVFormatContext s;
    s.streams = NULL; /* crafted file: no streams were ever created */
    s.nb_streams = 0;
    return nsv_read_chunk_old(&s, 16, 0);
}
