/*
 * Repo: uclouvain/openjpeg
 * Commit: c535531f03369623b9b833ef41952c62257b507e ("opj_t2_encode_packet():
 * fix potential write heap buffer overflow (#992)")
 * CVE: none
 * Original file: src/lib/openjp2/t2.c
 * Original function: opj_t2_encode_packet()
 *
 * Bug: opj_t2_encode_packet() serializes one JPEG2000 packet into a
 * caller-supplied output buffer `dest`, tracking remaining capacity in
 * `length` (an unsigned OPJ_UINT32). When SOP markers are enabled for
 * the codestream (`tcp->csty & J2K_CP_CSTY_SOP`), it writes a fixed
 * 6-byte SOP marker unconditionally, before checking whether `length`
 * even has 6 bytes left:
 *
 *     if (tcp->csty & J2K_CP_CSTY_SOP) {
 *         c[0] = 255; c[1] = 145; c[2] = 0; c[3] = 4;
 *         c[4] = (tile->packno >> 8) & 0xff;
 *         c[5] = tile->packno & 0xff;
 *         c += 6;
 *         length -= 6;
 *     }
 *
 * If fewer than 6 bytes remain in the output buffer (a small or
 * near-full destination, which is reachable during codestream
 * encoding with certain tile/precinct/quality-layer configurations),
 * `c[0]`..`c[5]` write past the end of `dest` -- a heap buffer
 * overflow, since `dest` is a heap-allocated encoding buffer sized by
 * the caller for the estimated codestream length. Compounding this,
 * `length` is unsigned: `length -= 6` when `length < 6` UNDERFLOWS to
 * a huge value near UINT32_MAX, so any subsequent "do we have enough
 * room left" check based on `length` is silently defeated for the
 * rest of the packet, allowing further unbounded overflow writes.
 * The fix adds an explicit `if (length < 6) { ...error...; return
 * OPJ_FALSE; }` guard before the write (and a matching `length < 2`
 * guard before the analogous 2-byte EPH marker write later in the
 * same function).
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow" / "WRITE of size 1" at `c[4] = ...`
 * (the 5th byte of the SOP marker, one past the end of a
 * 4-byte-remaining destination buffer) when `length` is smaller than
 * the fixed marker size.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

typedef unsigned char OPJ_BYTE;
typedef uint32_t OPJ_UINT32;
typedef int OPJ_BOOL;
#define OPJ_TRUE 1
#define OPJ_FALSE 0

#define J2K_CP_CSTY_SOP 0x2u

/* --- BEFORE (vulnerable) snippet begins: src/lib/openjp2/t2.c, opj_t2_encode_packet() --- */
static OPJ_BOOL
t2_encode_packet_sop(OPJ_UINT32 csty, OPJ_UINT32 packno,
                     OPJ_BYTE *dest, OPJ_UINT32 length,
                     OPJ_UINT32 *p_data_written)
{
    OPJ_BYTE *c = dest;

    /* <SOP 0xff91> */
    if (csty & J2K_CP_CSTY_SOP) {
        /* CWE-122: `length` (remaining room in `dest`) is never checked
         * against the 6 bytes this marker needs before writing them. */
        c[0] = 255;
        c[1] = 145;
        c[2] = 0;
        c[3] = 4;
        c[4] = (OPJ_BYTE)((packno >> 8) & 0xff);
        c[5] = (OPJ_BYTE)(packno & 0xff);
        c += 6;
        length -= 6; /* also underflows (unsigned) when length < 6 */
    }
    /* </SOP> */

    *p_data_written = (OPJ_UINT32)(c - dest);
    (void)length;
    return OPJ_TRUE;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A near-full output buffer: only 4 bytes remain for this packet,
     * but the SOP marker unconditionally writes 6. Heap-allocated, so
     * ASan can catch the overflow precisely. */
    OPJ_UINT32 remaining = 4;
    OPJ_BYTE *dest = malloc(remaining);
    OPJ_UINT32 written = 0;

    if (!dest) {
        return 1;
    }

    t2_encode_packet_sop(J2K_CP_CSTY_SOP, 1u, dest, remaining, &written);

    printf("wrote %u bytes into a %u-byte buffer\n", written, remaining);

    free(dest);
    return 0;
}
