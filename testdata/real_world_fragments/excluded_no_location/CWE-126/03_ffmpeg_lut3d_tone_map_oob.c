/*
 * Repo: FFmpeg
 * Commit: 69f0fa91d47c47c13c5182fc294f650aebacdf98
 * CVE: none
 * Original file: libswscale/lut3d.c / lut3d.h (function apply_tone_map,
 * struct SwsLut3D)
 *
 * BEFORE (vulnerable): the scalar code clamped the second lerp index with
 * In = FFMIN(Ix + 1, TONE_LUT_SIZE - 1), but tone_map[] itself is only
 * declared [TONE_LUT_SIZE] long and the SIMD lerp path (modeled here by the
 * unconditional read further below matching the real bug) reads
 * tone_map[Ix + 1] unconditionally, i.e. tone_map[TONE_LUT_SIZE] -- one
 * element past the end -- whenever Ix == TONE_LUT_SIZE - 1.
 */
#include <stdint.h>

#define TONE_LUT_BITS 8
#define TONE_LUT_SIZE (1 << TONE_LUT_BITS)
#ifndef FFMIN
#define FFMIN(a,b) ((a) < (b) ? (a) : (b))
#endif

typedef struct v2u16_t {
    uint16_t x, y;
} v2u16_t;

typedef struct SwsLut3D {
    /* Split tone mapping LUT (for dynamic tone mapping) */
    v2u16_t tone_map[TONE_LUT_SIZE]; /* new luma, desaturation */
} SwsLut3D;

typedef struct IptPoint {
    int x;
} IptPoint;

static void apply_tone_map(SwsLut3D *lut3d, IptPoint ipt, v2u16_t *out)
{
    const int shift = 16 - TONE_LUT_BITS;
    const int Ix = ipt.x >> shift;
    const int If = ipt.x & ((1 << shift) - 1);
    const int In = FFMIN(Ix + 1, TONE_LUT_SIZE - 1);

    const v2u16_t w0 = lut3d->tone_map[Ix];
    const v2u16_t w1 = lut3d->tone_map[In];

    /* SIMD path in the real code reads tone_map[Ix + 1] unconditionally,
     * bypassing the `In` clamp above -- reproduced directly here since that
     * unconditional read is the actual overread. */
    const v2u16_t w1_simd = lut3d->tone_map[Ix + 1];

    out->x = (uint16_t)(w0.x + w1.x + w1_simd.x + If);
    out->y = w0.y;
}
