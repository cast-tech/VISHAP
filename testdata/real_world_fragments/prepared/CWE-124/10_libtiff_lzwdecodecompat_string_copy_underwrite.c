/*
 * Repo: vadz/libtiff (GitHub mirror of the original libtiff CVS/SVN
 * project; upstream now at gitlab.com/libtiff/libtiff)
 * Commit: f68f949e72c115f14cc6b351bce14accfe344f5b ("fixed buffer
 * underflow bug (#2065)")
 * CVE: none (pre-dates CVE numbering for libtiff; filed as libtiff's
 * own Bugzilla #2065)
 * Original file: libtiff/tif_lzw.c
 * Original function: LZWDecodeCompat()
 *
 * Bug: the legacy ("compat") LZW decoder maintains a code table of
 * linked chains (`code_t`, linked via `->next`); each code's `length`
 * field is supposed to equal the number of nodes in its chain, and is
 * derived incrementally while building the table: `free_entp->length
 * = free_entp->next->length + 1`. When decoding a code that maps to a
 * string (code >= 256), the decoder first advances the output pointer
 * by the code's `length` (which is how many bytes the caller believes
 * are about to be written, and how the surrounding `occ` byte-budget
 * bookkeeping was sized), then walks the `->next` chain BACKWARD from
 * that position, writing one byte per node:
 *
 *     op += codep->length, occ -= codep->length;
 *     tp = op;
 *     do {
 *         *--tp = codep->value;
 *     } while ((codep = codep->next) != NULL);
 *
 * On a crafted/corrupted LZW stream, the code table can end up with a
 * `next` chain that is actually LONGER than the `length` value stored
 * for its head entry (the incremental length bookkeeping and the
 * `next` linkage can be desynchronized by carefully chosen code
 * sequences). The loop's only termination condition is reaching a
 * NULL `next` pointer -- it does NOT stop after `codep->length`
 * iterations. So it keeps decrementing `tp` and writing past the
 * point where `op - codep->length` (the true start of the reserved
 * region) was, continuing into memory BEFORE the output buffer -- a
 * classic CWE-124 buffer underwrite driven by an untrusted
 * "walk backward while a linked chain says so" loop. The fix
 * introduces `op_orig = op` (the true reserved-region start) and adds
 * `&& tp > op_orig` to the loop condition, bounding the backward walk
 * to the bytes actually reserved.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... READ/WRITE of size 1 ... 2 bytes
 * to the left of a 3-byte region" at the `*--tp = codep->value;` line
 * below, for a 5-node chain whose head entry's (corrupted) `length`
 * claims only 3.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef long tmsize_t;

#define CSIZE 4096
typedef struct code_ent {
    struct code_ent *next;
    int length;            /* claimed chain length (corruptible) */
    unsigned char value;
} code_t;

static code_t codetab[CSIZE];

/* --- BEFORE (vulnerable) snippet begins: libtiff/tif_lzw.c, LZWDecodeCompat() --- */
static void
copy_decoded_string(char **opp, tmsize_t *occp, code_t *codep)
{
    char *op = *opp;
    tmsize_t occ = *occp;
    char *tp;

    /* real code: assert(occ>=(tmsize_t)(codep->length)); -- this only
     * checks the CLAIMED length against the remaining budget; it does
     * not (and cannot) check the actual number of `next` links that
     * the loop below will walk. */
    op += codep->length, occ -= codep->length;
    tp = op;
    do {
        *--tp = codep->value;
    } while ((codep = codep->next) != NULL);
    /* CWE-124: this walks exactly as many nodes as the `next` chain
     * has, NOT as many as `codep->length` claimed. If the chain is
     * longer than `length` (a corrupted/crafted code table), `tp`
     * runs past `op - length`, writing before the output buffer's
     * reserved region. */

    *opp = op;
    *occp = occ;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Build a 5-node `next` chain -- mirrors the incremental chain
     * construction `free_entp->next = oldcodep` performed while
     * decoding a crafted LZW stream -- but give the head entry a
     * `length` of 3: exactly the length/chain-length desync a
     * corrupted code table produces. The output buffer is sized (and
     * the byte budget `occ0` set) to match the trusted, but wrong,
     * `length` field. */
    for (int i = 0; i < 5; i++) {
        codetab[i].value = (unsigned char) ('A' + i);
        codetab[i].next = (i + 1 < 5) ? &codetab[i + 1] : NULL;
    }
    codetab[0].length = 3;   /* corrupted: real chain has 5 nodes */

    tmsize_t occ0 = 3;
    char *buf = malloc((size_t) occ0);
    char *op = buf;
    tmsize_t occ = occ0;

    copy_decoded_string(&op, &occ, &codetab[0]);

    printf("buf=%p op=%p occ=%ld\n", (void *) buf, (void *) op, occ);
    free(buf);
    return 0;
}
