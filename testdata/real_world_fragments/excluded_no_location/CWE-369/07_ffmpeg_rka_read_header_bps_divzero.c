/*
 * Repo: FFmpeg
 * Commit: ec5edc09463ebdea86314f6b54b46392e2396123
 * CVE: none (found by OSS-Fuzz)
 * Original file: libavformat/rka.c (function rka_read_header)
 *
 * BEFORE (vulnerable) snippet: st->duration = nb_samples / (channels *
 * (bps >> 3)); for bps == 1 (unrejected by the demuxer), bps >> 3 evaluates
 * to 0, making the divisor channels * 0 == 0.
 */

#include <stdint.h>

typedef struct AVChannelLayoutStub {
    int nb_channels;
} AVChannelLayoutStub;

typedef struct AVCodecParametersStub {
    AVChannelLayoutStub ch_layout;
    int sample_rate;
    int bits_per_raw_sample;
} AVCodecParametersStub;

typedef struct AVStreamStub {
    int64_t duration;
} AVStreamStub;

void rka_read_header_fragment(AVStreamStub *st, AVCodecParametersStub *par,
                               int channels, int samplerate, int bps,
                               int64_t nb_samples)
{
    par->ch_layout.nb_channels = channels;
    par->sample_rate = samplerate;
    par->bits_per_raw_sample = bps;
    st->duration = nb_samples / (channels * (bps >> 3));
}
