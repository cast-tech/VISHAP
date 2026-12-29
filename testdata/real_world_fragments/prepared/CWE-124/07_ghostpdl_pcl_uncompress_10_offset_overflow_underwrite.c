/*
 * Repo: ArtifexSoftware/ghostpdl (also mirrored as live-clones/ghostscript)
 * Commit: fb21305a82d8037b56e55b41c13d34876fdac5e0 ("Bug 709192 - ID 1016")
 * CVE: none (internal QA/fuzzing bug tracker ID, no CVE assigned)
 * Original file: pcl/pcl/rtrstcmp.c
 * Original function: uncompress_10()
 *
 * Bug: uncompress_10() decodes PCL "seed row" mode-10 compressed raster
 * data. Each command byte can carry an "extended offset": if the
 * offset field in the command byte equals 3, the real value is read
 * from a chain of continuation bytes,
 *
 *     offset = (val >> 3) & 0x3;
 *     if (offset == 3) {
 *         do {
 *             if (i <= 0) goto tidy_up;
 *             offset += *pin;
 *             i--;
 *         } while (*pin++ == 0xff);
 *     }
 *     ...
 *     pb += offset * 3;
 *     if ((pb + 3) > plim)
 *         break;
 *     *pb++ = ...; *pb++ = ...; *pb++ = ...;
 *
 * `offset` is a plain `int`, accumulated from attacker-controlled
 * compressed-stream bytes with NO cap on how many 0xff continuation
 * bytes can precede a non-0xff terminator, so it can grow arbitrarily
 * large. It is then multiplied by 3 and added directly to the output
 * cursor `pb`. Once `offset` exceeds INT_MAX/3 (~715,827,882),
 * `offset * 3` overflows the signed int and (as implemented, and as
 * it behaves under typical two's-complement wraparound) can produce a
 * large NEGATIVE value, so `pb += offset * 3` walks `pb` to an
 * address far BEFORE `pout->pdata` rather than forward within the
 * output row. The only bounds check performed afterward,
 * `(pb + 3) > plim`, is an UPPER bound only -- nothing checks
 * `pb >= pout->pdata` -- so the subsequent `*pb++ = ...` writes land
 * before the start of the destination buffer. The upstream fix
 * (in the do/while accumulation loop itself) adds
 * `if (offset >= ARCH_MAX_UINT / 6) goto tidy_up;`, rejecting the
 * input before `offset * 3` can ever overflow, exactly matching the
 * commit message: "Add a check to make sure that it cannot overflow
 * the later multiply by 3, which could lead to attempts to write
 * before the start of the buffer."
 *
 * Verification: compiled and run under
 * `-fsanitize=undefined -fno-sanitize-recover=undefined`; UBSan traps
 * with "signed integer overflow: 739500004 * 3 cannot be represented
 * in type 'int'" at the `pb += offset * 3;` line below, confirming
 * the exact mechanism the upstream fix targets (an out-of-range
 * pointer that -- unguarded, as in the original code -- goes on to be
 * dereferenced for a write before the output buffer).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char byte;

typedef struct {
    byte *pdata;
    int size;
} pcl_seed_row_t;

/* --- BEFORE (vulnerable) snippet begins: pcl/pcl/rtrstcmp.c, uncompress_10() --- */
static void
uncompress_10(pcl_seed_row_t *pout, const byte *pin, int in_size)
{
    int i = in_size;
    byte *pb = pout->pdata;
    byte *plim = pb + pout->size;
    unsigned pixel = 0x00aa55; /* stand-in decoded pixel value */

    while (i-- > 0) {
        int offset;
        byte val = *pin++;

        offset = (val >> 3) & 0x3;
        if (offset == 3) {
            /* Unbounded accumulation: every 0xff continuation byte adds
             * 255 to `offset`, with no upper limit on how many such
             * bytes may appear before a terminator. */
            do {
                if (i <= 0) {
                    return; /* "source end premature" in the original */
                }
                offset += *pin;
                i--;
            } while (*pin++ == 0xff);
        }

        /* CWE-124: once `offset` exceeds INT_MAX/3, this multiply
         * overflows a signed int and can wrap `pb` to an address far
         * BEFORE `pout->pdata`. Only the upper bound is checked below. */
        pb += offset * 3;

        if ((pb + 3) > plim)
            break; /* upper-bound check only -- no `pb >= pout->pdata` check */

        *pb++ = (byte)((pixel >> 16) & 0xff);
        *pb++ = (byte)((pixel >> 8) & 0xff);
        *pb++ = (byte)(pixel & 0xff);
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Build a mode-10 compressed stream: one command byte selecting the
     * "extended offset" encoding (bits 4:3 == 3), followed by a long
     * run of 0xff continuation bytes (each contributes +255 to
     * `offset`) and a final non-0xff terminator byte. With ~2.9
     * million continuation bytes, the accumulated `offset` reaches
     * 739,500,004 -- just past INT_MAX/3 -- so `offset * 3` overflows,
     * exactly the scenario the real upstream fix guards against. */
    size_t n_cont = 2900000;
    size_t total = 1 + n_cont + 1;
    byte *pin = malloc(total);
    byte out[16];
    pcl_seed_row_t row;

    if (!pin) {
        return 1;
    }

    pin[0] = 0x18;                 /* val: offset field == 3 -> extended offset */
    memset(pin + 1, 0xff, n_cont); /* continuation bytes: +255 each, keep looping */
    pin[total - 1] = 0x01;         /* terminator byte: +1, != 0xff, ends the loop */

    row.pdata = out;
    row.size = (int)sizeof(out);

    uncompress_10(&row, pin, (int)total);

    free(pin);
    printf("done\n");
    return 0;
}
