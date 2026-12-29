/*
 * Repo: libjpeg-turbo/libjpeg-turbo
 * Commit: dc4a93fab3d7fdbcb5be462c67e6d5153fd5297f
 *   ("Fix FPE w/ jpegtran -drop & -trim on corrupt JPEG")
 * CVE: none
 * Original file: transupp.c
 * Original function: requant_comp()
 *
 * Bug: jpegtran's `-drop`/`-trim` lossless-transform path re-quantizes
 * DCT coefficients from a source table (`qtblptr`) to a destination
 * table (`qtblptr1`) supplied by a second, attacker-controllable input
 * JPEG. For every one of the 64 coefficients in the table:
 *
 *     temp = qtblptr->quantval[k];
 *     qval = qtblptr1->quantval[k];
 *     if (temp != qval) {
 *         temp *= ptr[k];
 *         temp += qval >> 1;
 *         DIVIDE_BY(temp, qval);   // expands to "temp /= qval;" (FAST_DIVIDE)
 *                                  // or "if (temp>=qval) temp/=qval; else temp=0"
 *         ptr[k] = temp;
 *     }
 *
 * `qtblptr1->quantval[k]` is read directly from the second input
 * JPEG's DQT (Define Quantization Table) marker with no validation
 * that any entry is nonzero -- the JPEG spec allows a quantization
 * table entry to be any 8/16-bit value the encoder wrote, and the
 * decoder happily stores a literal 0. When `qval == 0`, `temp != qval`
 * is still true (temp is a nonzero source-table entry, the common
 * case), so the block executes `DIVIDE_BY(temp, qval)`. Both macro
 * expansions perform an actual integer division by `qval` whenever
 * `temp >= qval` -- which, since `qval` is 0 and `temp` was just
 * bumped by `qval >> 1` == 0 and is non-negative, is always true --
 * so this is a genuine, unconditional division by zero (SIGFPE) on a
 * crafted `-drop`/`-trim` transform, not merely a theoretical one.
 * Fixed by requiring `qval != 0` before entering the whole
 * requantization block.
 */
#include <stdint.h>
#include <string.h>

#define DCTSIZE2 64
typedef int16_t JCOEF;

typedef struct { JCOEF quantval[DCTSIZE2]; } JQUANT_TBL;

/* --- BEFORE (vulnerable) snippet begins: transupp.c:requant_comp() --- */
static void
requant_block(JCOEF *ptr, const JQUANT_TBL *qtblptr, const JQUANT_TBL *qtblptr1)
{
    JCOEF temp, qval;

    for (int k = 0; k < DCTSIZE2; k++) {
        temp = qtblptr->quantval[k];
        qval = qtblptr1->quantval[k];
        /* CWE-369: qval comes straight from the second (attacker-
         * controlled) input JPEG's quantization table and was never
         * checked for zero before being used as a divisor below. */
        if (temp != qval) {
            temp = (JCOEF)(temp * ptr[k]);
            if (temp < 0) {
                temp = (JCOEF)(-temp);
                temp = (JCOEF)(temp + (qval >> 1));
                if (temp >= qval) temp = (JCOEF)(temp / qval); else temp = 0;
                temp = (JCOEF)(-temp);
            } else {
                temp = (JCOEF)(temp + (qval >> 1));
                if (temp >= qval) temp = (JCOEF)(temp / qval); else temp = 0;
            }
            ptr[k] = temp;
        }
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    JCOEF ptr[DCTSIZE2];
    JQUANT_TBL src_tbl, dst_tbl;

    memset(ptr, 0, sizeof(ptr));
    ptr[0] = 5; /* nonzero coefficient */

    for (int k = 0; k < DCTSIZE2; k++)
        src_tbl.quantval[k] = 16; /* ordinary source quant table */

    memset(&dst_tbl, 0, sizeof(dst_tbl));
    /* Crafted 2nd JPEG's destination quant table entry 0 is 0 -- a
     * value the DQT parser accepts but the spec never intends to be
     * used as a divisor. */
    dst_tbl.quantval[0] = 0;

    requant_block(ptr, &src_tbl, &dst_tbl); /* SIGFPE: division by zero */
    return 0;
}
