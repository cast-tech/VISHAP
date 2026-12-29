/*
 * Repo: FFmpeg
 * Commit: ac659da58ea9769b53c393719c39317848459fec
 * CVE: none (trac ticket #7779)
 * Original file: libavcodec/snowenc.c (function get_dc)
 *
 * BEFORE (vulnerable) snippet: divides the OBMC-weighted DC accumulator ab
 * by aa (sum of squared OBMC weights) with no check that aa is non-zero;
 * an OBMC block entirely outside the plane leaves aa == 0, raising SIGFPE.
 */

#include <stdint.h>

#define LOG2_OBMC_MAX 8
#define ROUNDED_DIV(a,b) (((a) + ((b)>>1)) / (b))

int av_clip_uint8(int a);

int get_dc_fragment(int *b, int backup, int64_t ab, int aa)
{
    *b = backup;

    return av_clip_uint8( ROUNDED_DIV((int64_t)ab<<LOG2_OBMC_MAX, aa) ); //FIXME we should not need clipping
}
