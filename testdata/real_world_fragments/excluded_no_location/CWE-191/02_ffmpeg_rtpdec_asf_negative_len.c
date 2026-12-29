/*
 * Repo: FFmpeg
 * Commit: 5ea091fb5a12dc0210b8efdf30b573b87e21652b
 * CVE: none (Fixes MSVR-11-0088; RCE-class)
 * Original file: libavformat/rtpdec_asf.c (function asfrtp_parse_packet)
 *
 * BEFORE (vulnerable) snippet: cur_len = start_off + len_off - off is
 * computed from network-controlled fields with no validation that it (or
 * FFMIN(cur_len, len - off)) stays non-negative before being used as a
 * memcpy length / realloc size.
 */

#include <stdint.h>
#include <string.h>

typedef struct ASFContext {
    uint8_t *buf;
} ASFContext;

typedef struct AVIOContext AVIOContext;

#define FFMIN(a,b) ((a) < (b) ? (a) : (b))

void *av_realloc(void *ptr, unsigned long size);
void avio_skip(AVIOContext *pb, int64_t offset);

void asfrtp_parse_packet_fragment(ASFContext *asf, AVIOContext *pb,
                                   const uint8_t *buf, int len,
                                   int start_off, int len_off, int off,
                                   int out_len)
{
    {
        int cur_len = start_off + len_off - off;
        int prev_len = out_len;
        out_len += cur_len;
        asf->buf = av_realloc(asf->buf, out_len);
        memcpy(asf->buf + prev_len, buf + off,
               FFMIN(cur_len, len - off));
        avio_skip(pb, cur_len);
    }
}
