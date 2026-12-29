/*
 * Repo: FFmpeg
 * Commit: b0ee627ef9344a2606834806bdc8c64630495d07
 * CVE: none
 * Original file: libavcodec/vp9.c
 * Original function: decode_frame_header()
 *
 * Bug: s->td (a heap array pointer kept as part of the long-lived decoder
 * context) was released with av_free(s->td), which does not clear s->td
 * afterward. Later code checking `if (s->td)` to decide whether to
 * allocate/re-free it would find the stale, dangling pointer still
 * non-NULL - a mismatch between the allocate-once/free-once contract
 * (which requires av_freep()'s null-out-after-free semantics) and the
 * actually-used av_free().
 */

typedef struct VP9TileData VP9TileData;

typedef struct VP9Context VP9Context;
struct VP9Context {
    VP9TileData *td;
    int active_tile_cols;
};

static void vp9_tile_data_free(VP9TileData *td);
static void av_free(void *ptr);

static void decode_frame_header_cleanup(VP9Context *s)
{
    int i;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (s->td) {
        for (i = 0; i < s->active_tile_cols; i++)
            vp9_tile_data_free(&s->td[i]);
        av_free(s->td);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}
