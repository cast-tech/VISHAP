/*
 * Repo: libtiff/libtiff (mirrored at vadz/libtiff)
 * Commit: 24a2eee78b58ec9e416c331e38addd9de9f7cb62
 *   ("tif_getimage.c: avoid divide by zero on invalid YCbCr
 *   subsampling", libtiff bug #2235)
 * CVE: none
 * Original file: libtiff/tif_getimage.c
 * Original function: gtStripContig()
 *
 * Bug: gtStripContig() renders a contiguously-stored, YCbCr-compressed
 * strip into RGBA. It reads the image's TIFFTAG_YCBCRSUBSAMPLING pair
 * (`subsamplinghor`, `subsamplingver`) straight from the file's tag
 * directory and, per strip, rounds the number of rows to read up to a
 * multiple of the vertical subsampling factor:
 *
 *     TIFFGetFieldDefaulted(tif, TIFFTAG_YCBCRSUBSAMPLING,
 *                           &subsamplinghor, &subsamplingver);
 *     ...
 *     for (row = 0; row < h; row += nrow) {
 *         ...
 *         nrowsub = nrow;
 *         if ((nrowsub % subsamplingver) != 0)
 *             nrowsub += subsamplingver - nrowsub % subsamplingver;
 *         ...
 *     }
 *
 * TIFFTAG_YCBCRSUBSAMPLING is a plain SHORT pair tag an attacker fully
 * controls; nothing on this path rejects a subsampling value of 0
 * (only the *horizontal* factor was, at the time, sanity-checked
 * elsewhere -- the vertical one was not). A TIFF file declaring
 * YCbCrSubsampling = (h, 0) makes `nrowsub % subsamplingver` a modulo
 * by zero -- a division instruction under the hood, so this is a
 * genuine SIGFPE, not merely an incorrect result. Fixed by rejecting
 * `subsamplingver == 0` with a TIFFErrorExt() and returning failure
 * before the loop is ever entered.
 */
#include <stdint.h>
#include <stdio.h>

/* --- BEFORE (vulnerable) snippet begins: tif_getimage.c:gtStripContig() --- */
static int
gtStripContig_rowloop(uint32_t h, uint32_t rowsperstrip, uint16_t subsamplingver)
{
    uint32_t row, nrow, nrowsub, rowstoread;

    /* CWE-369: subsamplingver is read straight from the file's
     * YCbCrSubsampling tag with no check that it is nonzero before
     * being used as a modulus/divisor below. */
    for (row = 0; row < h; row += nrow) {
        rowstoread = rowsperstrip - (row % rowsperstrip);
        nrow = (row + rowstoread > h ? h - row : rowstoread);
        nrowsub = nrow;
        if ((nrowsub % subsamplingver) != 0)
            nrowsub += subsamplingver - nrowsub % subsamplingver;
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A crafted TIFF whose YCbCrSubsampling tag sets the vertical
     * subsampling factor to 0 -- a value the tag's SHORT type permits
     * and that was never rejected before this loop ran. */
    uint16_t attacker_subsamplingver = 0;
    return gtStripContig_rowloop(8, 4, attacker_subsamplingver);
}
