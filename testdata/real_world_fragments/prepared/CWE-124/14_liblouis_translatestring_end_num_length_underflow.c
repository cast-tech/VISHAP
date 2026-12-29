/*
 * Repo: liblouis/liblouis
 * Commit: acd9f6d7af... ("Fix two OOB writes")
 * CVE: none (OSS-Fuzz-found, fixed pre-release)
 * Original file: liblouis/lou_translateString.c
 * Original functions: translateString() (CTO_EndNum case),
 * for_updatePositions()
 *
 * Bug: while translating a Braille table's number-then-letter
 * sequence, translateString()'s CTO_EndNum handler unconditionally
 * decrements the shared output cursor:
 *
 *     case CTO_EndNum:
 *         if (table->letterSign && checkCharAttr(...))
 *             output->length--;
 *         break;
 *
 * with NO check that `output->length` is even positive first. A
 * crafted translation table + input can reach this case with
 * `output->length == 0`, driving it to -1. `output->length` (an
 * `int`) then feeds straight into `for_updatePositions()`, which the
 * very next character's translation calls to append its dots:
 *
 *     if ((output->length + outLength) > output->maxlength || ...)
 *         return 0;
 *     memcpy(&output->chars[output->length], outChars,
 *            outLength * CHARSIZE);
 *
 * The bounds check only guards the UPPER bound
 * (`output->length + outLength > maxlength`); a negative
 * `output->length` easily passes it (e.g. -1 + 2 <= maxlength), so
 * `&output->chars[output->length]` computes an address BEFORE the
 * `chars` array's start, and `memcpy()` writes there -- a CWE-124
 * buffer underwrite driven by an unchecked decrement two call frames
 * earlier. Fixed by adding `output->length > 0 &&` to the CTO_EndNum
 * guard (and an equivalent `(output->length + 1) > output->maxlength`
 * upper-bound check added to a sibling grouping-replacement path in
 * the same commit).
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "heap-buffer-overflow ... WRITE of size 4 ... located
 * 2 bytes before" the `chars` heap region at the `memcpy()` call in
 * update_positions(), exactly matching the upstream bug's mechanism.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned short widechar;
#define CHARSIZE (sizeof(widechar))

typedef struct {
    widechar *chars;
    int length;
    int maxlength;
} out_string_t;

/* --- BEFORE (vulnerable) snippet begins: lou_translateString.c --- */

/* Simplified stand-in for for_updatePositions(): appends outLength
 * widechars to output->chars at output->chars[output->length]. */
static int
update_positions(const widechar *outChars, int outLength, out_string_t *output)
{
    if ((output->length + outLength) > output->maxlength)
        return 0;
    /* CWE-124: if output->length is negative, this computes an
     * address BEFORE output->chars and memcpy() writes there. */
    memcpy(&output->chars[output->length], outChars, (size_t)outLength * CHARSIZE);
    output->length += outLength;
    return 1;
}

/* Simplified stand-in for translateString()'s CTO_EndNum case: no
 * check that output->length is positive before decrementing it. */
static void
handle_end_num(int letter_sign, int is_letter, out_string_t *output)
{
    if (letter_sign && is_letter)
        output->length--; /* CWE-124 root cause: no output->length > 0 guard */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    out_string_t output;
    output.maxlength = 32;
    output.chars = calloc((size_t)output.maxlength, CHARSIZE);
    output.length = 0; /* a number ends right at the very start of the
                           output buffer -- reachable via a crafted
                           table + input, as OSS-Fuzz found */

    /* A number-sign rule followed immediately by a letter drives the
     * CTO_EndNum handler, unconditionally decrementing output->length
     * from 0 to -1. */
    handle_end_num(/* letter_sign = */ 1, /* is_letter = */ 1, &output);

    /* The next character's translation appends its dots the normal
     * way -- but output->length is now -1. */
    widechar dots[2] = { 0x1, 0x2 };
    update_positions(dots, 2, &output);

    printf("output->length=%d\n", output.length);

    free(output.chars);
    return 0;
}
