/*
 * Repo: pnggroup/libpng (formerly glennrp/libpng)
 * Commit: 8a05766cb74af05c04c53e6c9d60c13fc4d59bf2
 *   ("[libpng16] Fix the calculation of row_factor in
 *   png_check_chunk_length")
 * CVE: CVE-2018-13785
 * Original file: pngrutil.c
 * Original function: png_check_chunk_length()
 * Bug: while sanity-checking an IDAT chunk's advertised length,
 *   png_check_chunk_length() computes a `row_factor` from the image's
 *   width/channels/bit-depth (all taken from the untrusted IHDR chunk
 *   of the PNG being parsed):
 *
 *       size_t row_factor =
 *          (png_ptr->width * png_ptr->channels * (bit_depth>8?2:1)
 *           + 1 + (interlaced?6:0));
 *
 *   The multiplication was performed using the (32-bit) types of
 *   `png_ptr->width`/`channels` themselves rather than first widening
 *   them to `size_t`, so for a sufficiently large crafted `width` the
 *   product wraps around 32 bits and `row_factor` can come out as
 *   exactly 0. Immediately afterward the code does
 *   `png_ptr->height > PNG_UINT_32_MAX / row_factor` -- a division by
 *   `row_factor` with no zero check, crashing the process on the
 *   crafted PNG. Fixed by casting each operand of the multiplication to
 *   `size_t` before multiplying, so the computation is done in
 *   (64-bit, on typical platforms) `size_t` arithmetic and can no
 *   longer wrap to 0 for realistic PNG dimensions.
 * Fragment note: `png_struct` reduced to the three IHDR-derived fields
 *   that feed the computation; PNG_UINT_32_MAX modeled as UINT32_MAX.
 */
#include <stdint.h>
#include <stdio.h>

typedef struct {
    uint32_t width;     /* from the untrusted IHDR chunk */
    uint8_t channels;
    uint8_t bit_depth;
    int interlaced;
} png_struct;

#define PNG_UINT_32_MAX UINT32_MAX

/*
 * Models png_check_chunk_length()'s row_factor / IDAT-size-limit
 * computation.
 */
static int png_check_chunk_length(png_struct *png_ptr, uint32_t height)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    uint32_t row_factor =
        (png_ptr->width * png_ptr->channels *
             (png_ptr->bit_depth > 8 ? 2 : 1)
         + 1 + (png_ptr->interlaced ? 6 : 0));

    uint32_t idat_limit;
    if (height > PNG_UINT_32_MAX / row_factor) /* division by zero when
                                                    row_factor wrapped
                                                    to 0 */
        idat_limit = PNG_UINT_32_MAX;
    else
        idat_limit = height * row_factor;
    /* --- BEFORE (vulnerable) snippet ends --- */

    printf("idat_limit=%u\n", idat_limit);
    return 0;
}

int main(void)
{
    png_struct png_ptr;
    /* Crafted IHDR: width chosen so that
       width * channels * (bit_depth>8?2:1) + 1 wraps to exactly 0
       modulo 2^32 in 32-bit arithmetic. With channels=3 (RGB) and
       bit_depth=8 (multiplier 1): 0x55555555 * 3 == 0xFFFFFFFF exactly,
       so adding 1 wraps around to 0 -- row_factor becomes 0. */
    png_ptr.width = 0x55555555u; /* 1,431,655,765 */
    png_ptr.channels = 3;
    png_ptr.bit_depth = 8;
    png_ptr.interlaced = 0;

    return png_check_chunk_length(&png_ptr, /*height=*/100);
}
