/*
 * Repo: WohlSoft/libFreeImage (an actively maintained continuation of
 * the original freeimage.sourceforge.io "FreeImage" library, used by
 * e.g. the Moondust/PGE engine; the same vulnerable line is present
 * verbatim -- same file, same line number -- in FreeImage 3.18.0 and
 * every unpatched fork/vendor copy descended from it)
 * Commit: this exact bug was independently confirmed and fixed
 * upstream-of-a-fork at marius-sucan/FreeImage-library commit
 * 0c9b29ba4f165c98fb3642ae13bb2e9b76ed07d5 ("BSplineRotate:
 * malloc(width * height * sizeof(double)) overflowed int"); as of
 * this writing WohlSoft/libFreeImage's copy of the file (and the
 * original 3.18.0 release it derives from) still contains the
 * unpatched line at Source/FreeImageToolkit/BSplineRotate.cpp:568.
 * CVE: none filed
 * Original file: Source/FreeImageToolkit/BSplineRotate.cpp
 * Original function: Rotate8Bit()
 *
 * Bug: Rotate8Bit() allocates a temporary `double` raster the size of
 * the whole image before B-spline-interpolating a rotation:
 *
 *     int width = FreeImage_GetWidth(dib);
 *     int height = FreeImage_GetHeight(dib);
 *     ...
 *     ImageRasterArray = (double*)malloc(width * height * sizeof(double));
 *     if(!ImageRasterArray) { FreeImage_Unload(dst); return NULL; }
 *     for(y = 0; y < height; y++) {
 *         double *pImage = &ImageRasterArray[y*width];
 *         BYTE *src_bits = FreeImage_GetScanLine(dib, height-1-y);
 *         for(x = 0; x < width; x++)
 *             pImage[x] = (double)src_bits[x];
 *     }
 *
 * `width` and `height` are plain `int`. `width * height` is therefore
 * computed as 32-bit signed `int` multiplication FIRST, and only
 * widened to `size_t` afterwards as part of passing it to `malloc()`.
 * At width == height == 65536, the mathematically correct product is
 * exactly 2^32, which -- as a 32-bit `int` -- wraps to 0. `malloc(0)`
 * is a valid call that typically returns a small, non-NULL pointer,
 * so the `!ImageRasterArray` NULL check passes. The copy loop that
 * follows then immediately writes an 8-byte `double` at
 * `pImage[0]` == `ImageRasterArray[0]`, into an allocation that is
 * (at most) a handful of bytes -- a CWE-122 heap-based buffer
 * overflow driven entirely by an unchecked, attacker-controllable
 * (via image dimensions) `int` overflow in the size computation
 * feeding `malloc()`. The upstream fix computes the pixel count in
 * `size_t` and rejects images whose raster wouldn't fit before ever
 * calling `malloc()`.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "heap-buffer-overflow ... WRITE of size 8 ... located
 * 0 bytes after" a 1-byte region at the `pImage[x] = (double)
 * src_bits[x];` line below (matching the upstream report's "0 bytes
 * after 1-byte region"), and UBSan additionally flags the "signed
 * integer overflow: 65536 * 65536" at the `malloc()` call itself.
 */
#include <stdio.h>
#include <stdlib.h>

typedef unsigned char BYTE;

static BYTE dummy_scanline[65536]; /* one real scanline's worth of source
                                       pixels -- enough for the single
                                       read this fragment reaches before
                                       aborting on the write */

static BYTE *get_scanline(int y)
{
    (void) y; /* stand-in for FreeImage_GetScanLine(dib, height-1-y) */
    return dummy_scanline;
}

/* --- BEFORE (vulnerable) snippet begins: Source/FreeImageToolkit/BSplineRotate.cpp, Rotate8Bit() --- */
static double *
rotate8bit_build_raster(int width, int height)
{
    /* CWE-122: width * height overflows `int` before malloc() ever
     * sees a size; at width==height==65536 the product wraps to 0. */
    double *ImageRasterArray = (double *) malloc(width * height * sizeof(double));
    if (!ImageRasterArray)
        return NULL;

    for (int y = 0; y < height; y++) {
        double *pImage = &ImageRasterArray[y * width];
        BYTE *src_bits = get_scanline(y);

        for (int x = 0; x < width; x++) {
            pImage[x] = (double) src_bits[x]; /* CWE-122: first write
                (y=0, x=0) already overruns the undersized allocation */
        }
    }
    return ImageRasterArray;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Exactly the dimensions the upstream report calls out: a 65536 x
     * 65536 8-bit image, where width*height==2^32 wraps to 0 as an
     * int. */
    double *raster = rotate8bit_build_raster(65536, 65536);

    printf("raster=%p\n", (void *) raster);
    free(raster);
    return 0;
}
