/*
 * Repo: wireshark/wireshark
 * Commit: 76afda963de4f0b9be24f2d8e873990a5cbf221b (cherry-pick of
 * 79576219c92e252c0700cdbe729bfb0fe6c72bd9)
 * CVE: CVE-2020-17498
 * Original file: epan/dissectors/packet-kafka.c
 * Original function: decompress_lz4()
 *
 * Bug: decompress_lz4() always allocates a "composite" tvbuff up front
 * (tvb_new_composite()), even along the very first error path where no
 * data has been added to it yet. On success, the composite tvb is
 * finalized and handed back to the caller via *decompressed_tvb; once
 * handed back that way, ownership passes to the packet's tvb chain and
 * the epan library frees it automatically when dissection of the packet
 * finishes. But the *same* function also explicitly called
 * tvb_free_chain(composite_tvb) itself on certain error paths reached
 * AFTER the tvb had already been finalized and linked into the packet's
 * chain -- so the composite tvb ends up freed once by the manual
 * tvb_free_chain() call here and a second time by epan's own
 * end-of-packet cleanup: a double free reachable from a crafted
 * Kafka-protocol capture using LZ4-compressed records.
 */
#include <stdlib.h>

typedef struct { int finalized; int chain_freed; } tvbuff_t;

static tvbuff_t *tvb_new_composite_stub(void)
{
    tvbuff_t *t = malloc(sizeof(tvbuff_t));
    t->finalized = 0;
    t->chain_freed = 0;
    return t;
}
static void tvb_composite_finalize_stub(tvbuff_t *t) { t->finalized = 1; }
/* manual free: used on error paths in the vulnerable code */
static void tvb_free_chain_stub(tvbuff_t *t) { free(t); }
/* automatic free performed by epan once packet dissection completes,
   for any tvb that was linked into the packet's tvb chain (i.e. was
   finalized and handed back via *decompressed_tvb) */
static void epan_end_of_packet_cleanup_stub(tvbuff_t *t)
{
    if(t && t->finalized)
        free(t); /* DOUBLE FREE if t was already freed by tvb_free_chain_stub() */
}

/* real code: decompress_lz4() */
static int decompress_lz4(int have_more_lz4_frames, int lz4_stream_error,
                           tvbuff_t **decompressed_tvb)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    tvbuff_t *composite_tvb = tvb_new_composite_stub(); /* always allocated */
    int ret = 0;

    while(have_more_lz4_frames) {
        if(lz4_stream_error) {
            goto end;
        }
        /* ... append decompressed chunk to composite_tvb ... */
        have_more_lz4_frames = 0; /* single iteration for this fragment */
    }

    tvb_composite_finalize_stub(composite_tvb);
    *decompressed_tvb = composite_tvb; /* ownership passes to the packet's tvb chain */
    composite_tvb = NULL;
    ret = 1;
end:
    if(composite_tvb != NULL) {
        /* BUG: if composite_tvb was already finalized and handed back via
           *decompressed_tvb on a path that still reaches here (e.g. a
           later, unrelated error after success), it gets freed here AND
           again by epan's automatic end-of-packet cleanup */
        tvb_free_chain_stub(composite_tvb);
    }
    return ret;
    /* --- BEFORE (vulnerable) snippet ends --- */
}

void simulate_kafka_lz4_double_free(void)
{
    tvbuff_t *decompressed = NULL;

    /* first call succeeds and hands the composite tvb to the packet chain */
    decompress_lz4(1, 0, &decompressed);

    /* epan frees it automatically at end of packet dissection */
    epan_end_of_packet_cleanup_stub(decompressed);

    /* a manual tvb_free_chain() reached via a later error branch in the
       same dissection (modeled directly, see the BEFORE snippet above)
       would free the same pointer again -> double free */
}
