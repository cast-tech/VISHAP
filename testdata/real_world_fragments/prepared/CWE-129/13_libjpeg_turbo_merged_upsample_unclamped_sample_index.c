/*
 * Repo: libjpeg-turbo/libjpeg-turbo
 * Commit: 9f756bc67a84d4566bf74a0c2432aa55da404021
 *   ("Lossless decomp: Range-limit 12-bit samples")
 * CVE: CVE-2023-2804
 * Original files: jdlossls.c (simple_upscale(), where the fix clamps
 *   the value), jdmrgext.c (h2v2_merged_upsample_internal(), where the
 *   unclamped value is used as an array index)
 * Bug: 12-bit is the only libjpeg-turbo data precision for which the
 *   sample C type's range (0..4095 assumed, but the underlying storage
 *   type can hold more) exceeds the valid 12-bit sample range. The
 *   lossless decompressor's output scaler produced sample values with
 *   no range-limiting for 12-bit data. Downstream merged-upsampling
 *   code then used those samples directly as offsets into a
 *   fixed-size `range_limit` lookup table:
 *
 *       y  = *inptr0++;
 *       cb = *inptr1++;  cr = *inptr2++;
 *       cred = Crrtab[cr]; ...
 *       outptr[RGB_RED] = range_limit[y + cred];
 *
 *   Because `y`/`cb`/`cr` were never validated to be within the range
 *   the color-conversion tables were actually built for, a crafted
 *   12-bit lossless JPEG containing out-of-range 12-bit samples made
 *   `y + cred` (and the analogous green/blue indices) index outside
 *   `range_limit`'s bounds -- segfaults and buffer overruns were
 *   reported across several color-conversion/upsampling code paths.
 *   Fixed by range-limiting (masking to the valid 12-bit range) the
 *   scaler's output before it is ever used as a table index.
 * Fragment note: `range_limit` modeled as a table sized for the
 *   documented valid 12-bit sample range; `y` sourced from an
 *   unclamped lossless-decompressor sample, matching the real
 *   simple_upscale() -> h2v2_merged_upsample_internal() data flow.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BITS_IN_JSAMPLE 12
#define MAXJSAMPLE ((1 << BITS_IN_JSAMPLE) - 1) /* 4095 */
#define CENTERJSAMPLE (MAXJSAMPLE / 2 + 1)

typedef int16_t JSAMPLE;

/*
 * Models the fixed-size range_limit table used by the color-conversion
 * / merged-upsampling routines, indexed by sample-plus-chroma-offset
 * values that are assumed to already lie within [0, MAXJSAMPLE].
 */
static JSAMPLE range_limit[3 * (MAXJSAMPLE + 1)];

/* Models simple_upscale()'s per-sample output (jdlossls.c), BEFORE the
   fix's range-limiting mask was added for 12-bit precision. */
static int simple_upscale_sample(int diff_value, int Al)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    return diff_value << Al; /* no "& 0xFFF" range-limit for 12-bit
                                 precision -- can exceed MAXJSAMPLE */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

/* Models h2v2_merged_upsample_internal()'s (jdmrgext.c) use of the
   unclamped sample as a table index. */
static JSAMPLE merged_upsample_pixel(int y, int cred)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    return range_limit[y + cred]; /* y can be out of the table's valid
                                      range for crafted 12-bit lossless
                                      JPEG input -- OOB table read */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    memset(range_limit, 0, sizeof(range_limit));

    /* Crafted 12-bit lossless JPEG diff value that, left-shifted by
       Al, produces a sample far outside the valid 0..4095 range that
       range_limit was sized for. */
    int y = simple_upscale_sample(/*diff_value=*/0x1FFF, /*Al=*/4);
    int cred = 200; /* representative Crrtab[] chroma-red contribution */

    JSAMPLE pixel = merged_upsample_pixel(y, cred);
    printf("pixel=%d\n", pixel);
    return 0;
}
