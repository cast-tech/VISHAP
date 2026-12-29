/*
 * Repo: FFmpeg
 * Commit: fb49d70adc4ba5152237a665dca4ef5b15953904
 * CVE: none (reported by Franciszek Kalinowski / isec.pl, Bartosz Smigielski)
 * Original file: libavformat/rtpenc_xiph.c (function ff_rtp_send_xiph)
 *
 * BEFORE (vulnerable) snippet: max_pkt_size = s->max_payload_size - 6 is
 * computed without checking max_payload_size >= 6; a small configured
 * payload size underflows max_pkt_size to a negative value used as a
 * buffer/packet size bound.
 */

#include <stdint.h>

typedef struct RTPMuxContext {
    int max_payload_size;
} RTPMuxContext;

typedef struct AVFormatContext AVFormatContext;

void av_log(void *ctx, int level, const char *fmt, ...);

void ff_rtp_send_xiph_fragment(AVFormatContext *s1, RTPMuxContext *s,
                                const uint8_t *buff)
{
    int max_pkt_size;
    uint8_t *q;
    (void)q;

    max_pkt_size = s->max_payload_size - 6; // ident+frag+tdt/vdt+pkt_num+pkt_length

    // set xiph data type
    switch (*buff) {
    default:
        break;
    }
}
