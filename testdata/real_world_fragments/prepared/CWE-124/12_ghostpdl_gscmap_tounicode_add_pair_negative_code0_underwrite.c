/*
 * Repo: ArtifexSoftware/ghostpdl (also mirrored as live-clones/ghostscript)
 * Commit: 03b9734b5639508044fc3536f37e3ea808d664f3 ("OSS-fuzz bug #476170120")
 * CVE: none (OSS-Fuzz-reported issue, no CVE assigned)
 * Original file: base/gsfcmap.c
 * Original function: gs_cmap_ToUnicode_add_pair()
 *
 * Bug: a fuzzed text string combined with a fuzzed CMap can make a
 * `gs_char` character code become extremely large. That value is
 * passed into `gs_cmap_ToUnicode_add_pair()` as `code0`, an `int`
 * (signed). A sufficiently large `gs_char` overflows the signed `int`
 * and becomes NEGATIVE. The function only guarded the UPPER bound:
 *
 *     if (code0 >= num_codes)
 *         return; -- must not happen.
 *     map[code0 * (cmap->value_size + 2)] = (uchar)(length >> 8);
 *     map[code0 * (cmap->value_size + 2) + 1] = (uchar)(length & 0xFF);
 *
 * A negative `code0` passes the `code0 >= num_codes` check trivially
 * (it's far less than `num_codes`), so execution falls straight
 * through to `map[code0 * (value_size + 2)] = ...`. With `code0`
 * negative, `code0 * (value_size + 2)` is a large negative offset,
 * and `map[...]` writes far BEFORE the start of the `map` allocation
 * -- a classic CWE-124 negative-index buffer underwrite, driven
 * entirely by an untrusted, unchecked-for-negativity index computed
 * from crafted PDF/PostScript CMap + text input. The fix adds the
 * missing lower-bound check: `if (code0 < 0 || code0 >= num_codes)`.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... WRITE of size 1 ... located 8
 * bytes before" the `map` heap region at the
 * `map[code0 * (cmap->value_size + 2)] = ...` line below, for
 * `code0 == -2`.
 */
#include <stdio.h>
#include <stdlib.h>

typedef unsigned char uchar;
typedef unsigned short ushort;

/* Simplified stand-in for the relevant fields of gs_cmap_ToUnicode_t
 * (base/gsfcmap.h) */
typedef struct gs_cmap_ToUnicode_s {
    int num_codes;
    int value_size;
    unsigned char *map;
} gs_cmap_ToUnicode_t;

/* --- BEFORE (vulnerable) snippet begins: base/gsfcmap.c, gs_cmap_ToUnicode_add_pair() --- */
static void
gs_cmap_ToUnicode_add_pair(gs_cmap_ToUnicode_t *cmap, int code0,
                            const ushort *u, unsigned int length)
{
    unsigned char *map = cmap->map;
    const int num_codes = cmap->num_codes;

    if (code0 >= num_codes)
        return; /* must not happen. */
    /* CWE-124: code0 can be negative here (overflowed gs_char), and
     * only the upper bound was ever checked. */
    map[code0 * (cmap->value_size + 2)] = (uchar)(length >> 8);
    map[code0 * (cmap->value_size + 2) + 1] = (uchar)(length & 0xFF);
    (void) u;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    gs_cmap_ToUnicode_t cmap;
    cmap.num_codes = 256;
    cmap.value_size = 2;
    cmap.map = calloc((size_t) cmap.num_codes, (size_t) cmap.value_size + 2);

    ushort u[1] = { 0x0041 };

    /* A fuzzed CMap + fuzzed text can make the source `gs_char` value
     * so large that, once narrowed to a signed `int` code0, it
     * overflows to negative -- exactly what OSS-Fuzz #476170120
     * found (a small negative value is used here purely so the
     * out-of-bounds write lands inside ASan's redzone rather than an
     * unmapped page, which is what a large negative offset would hit
     * first). */
    int code0 = -2;

    gs_cmap_ToUnicode_add_pair(&cmap, code0, u, 5);

    printf("done\n");
    free(cmap.map);
    return 0;
}
