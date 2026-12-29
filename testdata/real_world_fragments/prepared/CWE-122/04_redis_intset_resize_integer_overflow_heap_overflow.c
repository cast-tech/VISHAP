/*
 * Repo: redis/redis
 * Commit: a30d367a71b7017581cf1ca104242a3c644dec0f
 *   ("Fix Integer overflow issue with intsets (CVE-2021-32687)")
 * CVE: CVE-2021-32687
 * Original file: src/intset.c
 * Original function: intsetResize()
 * Bug: intsetResize() computed the new allocation size as
 *   `uint32_t size = len * intrev32ifbe(is->encoding);` -- a 32-bit
 *   multiplication of the (attacker-influenceable, via a large
 *   `set-max-intset-entries` config plus enough SADD calls) element
 *   count `len` by the per-element encoding width (2, 4, or 8 bytes).
 *   For a large enough `len`, this product overflows 32 bits and wraps
 *   to a small value, so `zrealloc(is, sizeof(intset) + size)` allocates
 *   a heap buffer far smaller than the intset actually needs. Callers
 *   then proceed to write `len` elements into that undersized buffer,
 *   a heap-based buffer overflow. Fixed by widening the computation to
 *   `uint64_t` and asserting it cannot exceed `SIZE_MAX`.
 * Fragment note: `zrealloc`/`intrev32ifbe` stubbed to plain
 *   realloc()/identity; the write loop that overflows the undersized
 *   buffer is added to make the consequence of the truncated size
 *   concrete (mirrors intset.c's own element-insertion memmove/write
 *   pattern that always follows a resize).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t encoding; /* bytes per element: 2, 4, or 8 */
    uint32_t length;   /* number of elements */
    uint8_t contents[]; /* flexible array of `length` elements */
} intset;

static void *zrealloc(void *ptr, size_t size) { return realloc(ptr, size); }
static uint32_t intrev32ifbe(uint32_t v) { return v; } /* little-endian stub */

/* --- BEFORE (vulnerable) snippet begins --- */
static intset *intsetResize(intset *is, uint32_t len)
{
    uint32_t size = len * intrev32ifbe(is->encoding); /* can overflow
                                                           32 bits */
    is = zrealloc(is, sizeof(intset) + size);
    return is;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    intset *is = malloc(sizeof(intset));
    is->encoding = 8; /* INTSET_ENC_INT64 */
    is->length = 0;

    /* An admin-configurable set-max-intset-entries set very large, plus
       enough SADD calls, lets `len` reach a value where
       len * 8 overflows 32 bits (e.g. len == 0x20000001 -> product wraps
       to 8 bytes instead of ~4GB). */
    uint32_t len = 0x20000001u; /* 536,870,913 */

    is = intsetResize(is, len); /* allocates far too little memory */

    /* Real intset.c code (e.g. intsetAdd()/intsetUpgradeAndAdd()) then
       writes `len` elements into is->contents -- overflowing the
       undersized heap allocation. Demonstrated here with a representative
       write of the last element, exactly as the real code does after a
       resize. */
    uint64_t *elements = (uint64_t *) is->contents;
    elements[len - 1] = 0x4141414141414141ULL; /* heap buffer overflow */

    printf("wrote element at index %u\n", len - 1);
    free(is);
    return 0;
}
