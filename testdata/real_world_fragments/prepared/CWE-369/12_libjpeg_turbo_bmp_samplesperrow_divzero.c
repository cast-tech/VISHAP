/*
 * Repo: libjpeg-turbo/libjpeg-turbo
 * Commit: 43e84cff1bb2bd8293066f6ac4eb0df61ddddbc6
 *   ("tjLoadImage(): Fix FPE triggered by malformed BMP")
 * CVE: CVE-2018-1152
 * Original files: rdbmp.c (start_input_bmp(), missing guard added here),
 *   jmemmgr.c (alloc_sarray(), where the division actually happens)
 * Bug: BMP files carry 32-bit width/height fields, so a crafted BMP's
 *   `biWidth` can be up to 4294967295. start_input_bmp() passed
 *   `samplesperrow = biWidth * cinfo->input_components` straight to
 *   `alloc_sarray()` with no overflow check. For biWidth == 1073741824
 *   and input_components == 4, the 32-bit product wraps around to
 *   exactly 0. Inside alloc_sarray() (jmemmgr.c), that 0 is then used
 *   as a divisor:
 *
 *       ltemp = (MAX_ALLOC_CHUNK - sizeof(large_pool_hdr)) /
 *               ((long)samplesperrow * sizeof(JSAMPLE));
 *
 *   -- a division by zero (SIGFPE), crashing the process while loading
 *   the malformed BMP via tjLoadImage(). The `ltemp <= 0` sanity check
 *   that would have caught a degenerate `samplesperrow` runs only
 *   AFTER this division. Fixed by adding an explicit 64-bit overflow
 *   check on `biWidth * input_components` in start_input_bmp() before
 *   ever computing `samplesperrow`.
 * Fragment note: alloc_sarray() reduced to just the divide that
 *   matters; JDIMENSION/JSAMPLE stand in for their libjpeg-turbo
 *   typedefs.
 */
#include <stdint.h>
#include <stdio.h>

typedef uint32_t JDIMENSION;
typedef unsigned char JSAMPLE;

#define MAX_ALLOC_CHUNK 1000000000L /* representative large-chunk limit */

/* Stand-in for jmemmgr.c's alloc_sarray(): only the divide-by-zero-
   relevant computation is modeled. */
static long alloc_sarray_ltemp(JDIMENSION samplesperrow)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    long ltemp = (MAX_ALLOC_CHUNK - sizeof(long)) /
                 ((long) samplesperrow * (long) sizeof(JSAMPLE));
    /* --- BEFORE (vulnerable) snippet ends --- */
    return ltemp;
}

/* Models start_input_bmp()'s row-buffer sizing before calling
   alloc_sarray(). */
static long start_input_bmp(uint32_t biWidth, int input_components)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    /* No check that biWidth * input_components fits in 32 bits before
       this multiplication (the fix adds one right here). */
    JDIMENSION samplesperrow = (JDIMENSION) (biWidth * (uint32_t) input_components);
    /* --- BEFORE (vulnerable) snippet ends --- */

    return alloc_sarray_ltemp(samplesperrow);
}

int main(void)
{
    /* Crafted BMP header: biWidth = 1,073,741,824 with a 4-component
       (RGBA) target buffer -> 1073741824 * 4 == 2^32, which wraps to 0
       in 32-bit JDIMENSION arithmetic. */
    long ltemp = start_input_bmp(1073741824u, 4);
    printf("ltemp=%ld\n", ltemp);
    return 0;
}
