/*
 * Repo: libgd/libgd
 * Commit: 22d1379e649037b751e7053097b66f46b4942050 ("gd_tiff: fix
 *   integer overflow in createFromTiffRgba() (GHSA-xxr2-j7hw-3698)")
 * CVE: none formally assigned (GHSA-xxr2-j7hw-3698)
 * Original file: src/gd_tiff.c
 * Original function: createFromTiffRgba()
 * Bug: when decoding a TIFF image, createFromTiffRgba() allocates its
 *   RGBA pixel buffer with:
 *
 *       buffer = (uint32_t *)gdCalloc(sizeof(uint32_t), width * height);
 *
 *   `width` and `height` come straight from the (untrusted) TIFF
 *   header. `width * height` is computed with no overflow check at
 *   all before being passed to `gdCalloc()` as its element count; for
 *   a crafted TIFF whose `width * height` reaches around 2^30, this
 *   product wraps to a small (near-zero) value in 32-bit arithmetic.
 *   `gdCalloc()`'s own internal `nmemb * size` overflow check cannot
 *   catch this, because by the time it runs, `width * height` has
 *   ALREADY wrapped -- it is handed a small `nmemb` that legitimately
 *   multiplies safely by `sizeof(uint32_t)`. `TIFFReadRGBAImage()` is
 *   then called and writes the full, un-wrapped `width * height * 4`
 *   bytes into that undersized buffer -- a heap buffer overflow that
 *   the report notes can lead to remote code execution, especially on
 *   libc implementations (musl, bionic, uClibc) whose `calloc()` does
 *   not itself detect multiplicative overflow. Fixed by guarding the
 *   allocation with explicit `overflow2()` checks on both
 *   `width * height` and `(width * height) * sizeof(uint32_t)` before
 *   ever calling `gdCalloc()`.
 * Fragment note: `gdCalloc()` stubbed to plain `calloc()`;
 *   `TIFFReadRGBAImage()` modeled as a fixed-stride write loop over
 *   `width * height` pixels, matching how the real libtiff call fills
 *   the buffer.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *gdCalloc(size_t nmemb, size_t size) { return calloc(nmemb, size); }

/* Stand-in for TIFFReadRGBAImage(): writes one uint32_t RGBA pixel per
   (width, height) position, exactly as many bytes as the real libtiff
   call would produce. */
static void TIFFReadRGBAImage_stub(uint32_t *buffer, uint32_t width,
                                    uint32_t height)
{
    for (uint64_t i = 0; i < (uint64_t) width * height; i++)
        buffer[i] = 0xFF000000u | (uint32_t) i; /* representative pixel */
}

/*
 * Models createFromTiffRgba()'s buffer allocation and fill.
 */
static int createFromTiffRgba(uint32_t width, uint32_t height)
{
    uint32_t *buffer;

    /* --- BEFORE (vulnerable) snippet begins --- */
    buffer = (uint32_t *) gdCalloc(sizeof(uint32_t),
                                    width * height); /* width * height
                                                         computed in
                                                         32-bit
                                                         arithmetic,
                                                         wraps for a
                                                         crafted TIFF */
    if (!buffer)
        return -1;

    TIFFReadRGBAImage_stub(buffer, width, height); /* writes the full,
                                                        un-wrapped pixel
                                                        count: heap
                                                        buffer overflow
                                                        when the
                                                        allocation
                                                        above wrapped
                                                        small */
    /* --- BEFORE (vulnerable) snippet ends --- */

    free(buffer);
    return 0;
}

int main(void)
{
    /* Crafted TIFF header: width * height == 2^30 + a bit, which wraps
       to a small value when multiplied in 32-bit arithmetic (e.g.
       65536 * 65537 == 4295032832, which is 0x1_0001_0000 -- wraps to
       0x00010000 == 65536 in 32-bit unsigned arithmetic). */
    uint32_t width = 65536;
    uint32_t height = 65537;

    return createFromTiffRgba(width, height);
}
