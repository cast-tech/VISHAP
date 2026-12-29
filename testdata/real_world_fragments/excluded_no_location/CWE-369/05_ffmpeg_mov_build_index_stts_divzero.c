/*
 * Repo: FFmpeg
 * Commit: f455f46455ae258d2d0ebc50a2e991fa020ba92d
 * CVE: none (ticket #223)
 * Original file: libavformat/mov.c (function mov_build_index)
 *
 * BEFORE (vulnerable) snippet: ctts_data[0].duration / stts_data[0].duration
 * is computed with no check that stts_data[0].duration is non-zero; a
 * malformed MOV file with stts_data[0].duration == 0 causes a divide by
 * zero.
 */

#include <stdint.h>

typedef struct MOVStts {
    int duration;
} MOVStts;

typedef struct MOVStreamContext {
    int64_t time_offset;
    int time_scale;
    int wrong_dts;
    MOVStts *ctts_data;
    MOVStts *stts_data;
} MOVStreamContext;

typedef struct MOVContext {
    int time_scale;
} MOVContext;

int64_t av_rescale(int64_t a, int64_t b, int64_t c);

void mov_build_index_fragment(MOVContext *mov, MOVStreamContext *sc)
{
    int64_t current_dts;
    int rescaled = sc->time_offset < 0 ? av_rescale(sc->time_offset, sc->time_scale, mov->time_scale) : sc->time_offset;
    current_dts = -rescaled;
    if (sc->ctts_data && sc->stts_data &&
        sc->ctts_data[0].duration / sc->stts_data[0].duration > 16) {
        /* more than 16 frames delay, dts are likely wrong
           this happens with files created by iMovie */
        sc->wrong_dts = 1;
    }
    (void)current_dts;
}
