/*
 * Repo: openssl
 * Commit: d5e37fc871be6910db931790b70323c78b332dff
 * CVE: none
 * Original file: crypto/ec/ecp_nistp521.c (function felem_diff_128_64)
 *
 * BEFORE (vulnerable) snippet: the additive constants two63m6/two63m5 use
 * "1<<62" instead of the intended "1<<63" (64p mod p headroom), so for
 * certain reachable input values "out[i] += two63m6 - in[i]" doesn't have
 * enough headroom and the subtraction underflows the limb.
 *
 * NOTE: this is a constant-value arithmetic bug, not a missing-bounds-check
 * pattern on tainted data -- see MANIFEST.json note; the static
 * "tainted-subtraction-without-a-preceding-check" heuristic used by
 * CWE-191's checker is not expected to flag this one (no missing
 * conditional check exists to detect -- the bug is a wrong constant).
 * Included for corpus completeness per the source markdown.
 */

#include <stdint.h>

typedef uint64_t limb;
typedef limb felem[9];
typedef limb largefelem[18];

static void felem_diff_128_64(largefelem out, const felem in)
{
    /*
     * In order to prevent underflow, we add 0 mod p before subtracting.
     */
    static const limb two63m6 = (((limb) 1) << 62) - (((limb) 1) << 5);
    static const limb two63m5 = (((limb) 1) << 62) - (((limb) 1) << 4);

    out[0] += two63m6 - in[0];
    out[1] += two63m5 - in[1];
}
