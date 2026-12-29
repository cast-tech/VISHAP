/*
 * Repo: freetype/freetype
 * Commit: a3bab162b2ae616074c8877a04556932998aeacd
 *   ("[sfnt] Fix heap buffer overflow (#59308).")
 * CVE: CVE-2020-15999 (actively exploited Chrome 0-day, reported by
 *   Google Project Zero / TAG)
 * Original file: src/sfnt/pngshim.c
 * Original function: Load_SBit_Png()
 * Bug: Load_SBit_Png() decodes a PNG image embedded as a color bitmap
 *   glyph (CBDT/sbix-style fonts). libpng reports the image's real
 *   dimensions, `imgWidth`/`imgHeight`, as full 32-bit values. The
 *   function truncated these into 16-bit fields
 *   (`metrics->width = (FT_UShort)imgWidth`, likewise height), computed
 *   `map->pitch = (int)(map->width * 4)` and sized/allocated the
 *   destination bitmap buffer from that ALREADY-TRUNCATED width/height
 *   -- and only THEN checked `map->rows > 0x7FFF || map->width >
 *   0x7FFF` to reject oversized bitmaps. Because the "too large" check
 *   ran against the truncated 16-bit fields (not the real 32-bit
 *   `imgWidth`/`imgHeight`), a crafted PNG whose real width/height
 *   wrapped to a small value modulo 65536 sailed through the check
 *   with a tiny allocation, while the PNG row-decoding loop that
 *   followed still copied data sized by the REAL (untruncated) width
 *   per row -- a heap-based buffer overflow. Fixed by moving the
 *   `imgHeight > 0x7FFF || imgWidth > 0x7FFF` check to BEFORE the
 *   truncating assignment and allocation, checking the real 32-bit
 *   values.
 * Fragment note: libpng/FT_Bitmap internals stubbed to the minimum
 *   needed to reproduce the truncate-then-allocate-then-check ordering
 *   bug; the row-copy loop stands in for the real PNG decode callback
 *   that libpng drives, which always copies a full `imgWidth`-wide row.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned short FT_UShort;

typedef struct {
    FT_UShort width;
    FT_UShort rows;
    int pitch;
    unsigned char *buffer;
} FT_Bitmap;

typedef struct {
    FT_UShort width;
    FT_UShort height;
} FT_Bitmap_Metrics;

/*
 * Models Load_SBit_Png()'s size-handling sequence for the color-bitmap
 * path (`populate_map_and_metrics == 1`).
 */
static int Load_SBit_Png(FT_Bitmap_Metrics *metrics, FT_Bitmap *map,
                          uint32_t imgWidth, uint32_t imgHeight)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    metrics->width = (FT_UShort) imgWidth;   /* truncates a real 32-bit
                                                 PNG width, e.g.
                                                 0x10004 -> 4 */
    metrics->height = (FT_UShort) imgHeight;

    map->width = metrics->width;
    map->rows = metrics->height;
    map->pitch = (int) (map->width * 4);
    map->buffer = malloc((size_t) map->pitch * map->rows); /* allocation
                                                                sized from
                                                                the
                                                                TRUNCATED
                                                                width/height */

    /* "reject too large bitmaps" check runs too late AND against the
       already-truncated fields, so a real width/height that wrapped to
       something small (like 4) sails through even though the true PNG
       is huge */
    if (map->rows > 0x7FFF || map->width > 0x7FFF) {
        free(map->buffer);
        return -1; /* FT_THROW( Array_Too_Large ) */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    /* Models libpng's row-decode callback, which always writes a full
       row sized by the REAL (untruncated) image width -- not the
       truncated map->width the buffer was actually sized for. */
    for (uint32_t y = 0; y < imgHeight; y++) {
        unsigned char *row = map->buffer + (size_t) y * imgWidth * 4;
        memset(row, 0x41, imgWidth * 4); /* heap buffer overflow: writes
                                             far past the tiny buffer
                                             allocated from the
                                             truncated width/height */
    }

    free(map->buffer);
    return 0;
}

int main(void)
{
    FT_Bitmap_Metrics metrics;
    FT_Bitmap map;
    memset(&map, 0, sizeof(map));

    /* Crafted PNG dimensions: 0x10004 truncates to 4 when cast to
       FT_UShort (65540 mod 65536 == 4), so the allocation ends up
       being for a 4x4-ish bitmap while the real decode writes rows
       65540 pixels wide. */
    return Load_SBit_Png(&metrics, &map, /*imgWidth=*/0x10004,
                          /*imgHeight=*/4);
}
