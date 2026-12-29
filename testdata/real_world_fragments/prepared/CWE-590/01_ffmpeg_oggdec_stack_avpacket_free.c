/*
 * Repo: FFmpeg
 * Commit: 17f30ab6a154e18e3d7b6bf57490dc971cd274ca
 * CVE: none
 * Original file: libavformat/oggdec.c
 * Original function: ogg_read_packet() (read_packet() callback path)
 *
 * Bug: `pkt` is a pointer to a caller-owned, stack-allocated AVPacket
 * (passed in by reference into the read_packet callback), but on the
 * out-of-memory error path it was handed to av_free(), which is invalid -
 * av_free()/free() on a stack address has no heap-chunk metadata for that
 * address and corrupts the heap or crashes. Upstream commit message,
 * verbatim: "The read_packet callback passes a pointer to a stack-allocated
 * AVPacket. Attempting to free it with av_free() makes no sense."
 *
 * This is a clean, direct CWE-590 match: the caller-side stack allocation is
 * modeled explicitly below (`AVPacket local_pkt;` + `&local_pkt`) so the
 * checker's address-of-a-local-then-freed pattern is visible even though the
 * original commit's own diff hunk only shows the callee side.
 */

typedef struct AVPacket AVPacket;
struct AVPacket {
    void *data;
    int size;
};

static void *av_packet_new_side_data(AVPacket *pkt, int type, int size);
static void av_free_packet(AVPacket *pkt);
static void av_free(void *ptr);

static int ogg_read_packet_case(AVPacket *pkt)
{
    void *side_data;

    /* --- BEFORE (vulnerable) snippet begins --- */
    side_data = av_packet_new_side_data(pkt, 0 /* AV_PKT_DATA_SKIP_SAMPLES */,
                                         10);
    if(side_data == 0) {
        av_free_packet(pkt);
        av_free(pkt);
        return -12; /* AVERROR(ENOMEM) */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return 0;
}

/* Caller: `pkt` above is always the address of a stack-local AVPacket owned
 * by the demuxer's read_packet callback contract, e.g.: */
static int caller_read_packet(void)
{
    AVPacket local_pkt;
    return ogg_read_packet_case(&local_pkt);
}
