/*
 * Repo: lldpd/lldpd
 * Commit: f131aa876233feef1a215d9c975e295e66a11cc6 ("lib: Fix a buffer
 * underflow in _lldpctl_dump_in_atom")
 * CVE: none
 * Original file: src/lib/atom.c
 * Original function: _lldpctl_dump_in_atom()
 *
 * Bug: _lldpctl_dump_in_atom() renders an input byte buffer as a
 * hex-with-separator string ("aa:bb:cc:...") into a freshly allocated
 * buffer sized `len = size * 3 + 1`. After the hex-dump loop (which
 * writes 3 bytes per input byte, including a trailing separator), the
 * code overwrites that last separator with a NUL terminator:
 *
 *     size_t i, len;
 *     ...
 *     for (i = 0; (i < size) && (max == 0 || i < max); i++)
 *         snprintf(buffer + i * 3, 4, "%02x%c", input[i], sep);
 *     if (max > 0 && size > max)
 *         snprintf(buffer + i * 3, sizeof(truncation) + 1, "%s", truncation);
 *     else
 *         *(buffer + i * 3 - 1) = 0;
 *
 * `i` is a `size_t` (unsigned). When `_lldpctl_dump_in_atom()` is
 * called with `size == 0` (an empty input buffer) and no `max`
 * truncation limit, the loop body never runs, so `i` stays 0, the
 * `max > 0 && size > max` truncation branch is not taken, and the
 * `else` arm computes `buffer + i * 3 - 1` = `buffer + 0 - 1`. Since
 * this is unsigned `size_t` arithmetic, `0 - 1` underflows to
 * SIZE_MAX rather than going negative, but pointer arithmetic wraps
 * modulo the address space, so `buffer + (i*3 - 1)` lands exactly on
 * `buffer - 1`: one byte BEFORE the start of the allocated buffer
 * (whose size, `size*3+1`, is just 1 byte for `size == 0`) -- a
 * classic CWE-124 heap buffer underwrite. The fix adds an `i > 0`
 * guard before taking this branch.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow" ("... 1 bytes to the left of a
 * 1-byte region") pointing at the `*(buffer + i * 3 - 1) = 0;` line
 * for a zero-length input.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* Simplified stand-in for lldpd's atom-buffer allocator
 * (_lldpctl_alloc_in_atom()): the real one tracks allocations on a
 * TAILQ owned by the atom so they're freed together, which is
 * irrelevant to the underwrite mechanism below. */
static char *alloc_in_atom(size_t len)
{
    return malloc(len);
}

/* --- BEFORE (vulnerable) snippet begins: src/lib/atom.c, _lldpctl_dump_in_atom() --- */
static const char *
dump_in_atom(const uint8_t *input, size_t size, char sep, size_t max)
{
    static const char truncation[] = "[...]";
    size_t i, len;
    char *buffer;

    if (max > 0 && size > max)
        len = max * 3 + sizeof(truncation) + 1;
    else
        len = size * 3 + 1;

    if ((buffer = alloc_in_atom(len)) == NULL)
        return NULL;

    for (i = 0; (i < size) && (max == 0 || i < max); i++)
        snprintf(buffer + i * 3, 4, "%02x%c", *(uint8_t *)(input + i), sep);
    if (max > 0 && size > max)
        snprintf(buffer + i * 3, sizeof(truncation) + 1, "%s", truncation);
    else
        /* CWE-124: for size == 0 (so i stays 0), `i * 3 - 1` underflows
         * as size_t arithmetic and lands on buffer[-1]. */
        *(buffer + i * 3 - 1) = 0;
    return buffer;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* An empty input buffer, no truncation limit -- exactly the case
     * the upstream fix's commit message describes: "Do not write a
     * zero byte before the beginning of the buffer when
     * _lldpctl_dump_in_atom is called with a zero length atom." */
    const char *result = dump_in_atom(NULL, 0, ':', 0);

    printf("result=%p\n", (const void *) result);
    free((void *) result);
    return 0;
}
