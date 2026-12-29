/*
 * Repo: cfengine/core
 * Commit: 3da06b4b164f075ad71376bc6fe5e11c2de3bcc8 ("Fixed heap buffer
 * overflow in files edit_line")
 * CVE: none (ticket ENT-13590, found via a `match_policy` fuzz PoC)
 * Original file: cf-agent/files_editline.c
 * Original function: MatchPolicy()
 *
 * Bug: when handling `INSERT_MATCH_TYPE_IGNORE_TRAILING`, MatchPolicy()
 * checks whether a heap-allocated buffer `final` (of size `final_size`,
 * INCLUDING its NUL terminator) already ends with the regex suffix
 * "\s*" before appending one, by comparing 3 bytes at a fixed offset
 * from the end:
 *
 *     if (!StringEqualN(final + final_size - 5, "\\s*", 3))
 *
 * `StringEqualN()` -> `StringSafeCompareN()` ultimately calls
 * `strncmp()` on whatever pointer it is given; it has no way to know
 * whether that pointer actually lies within the `final` allocation.
 * `final_size - 5` assumes `final` is at least 5 bytes -- but nothing
 * upstream guarantees that: `final` can legitimately be a short
 * string (e.g. `final_size == 4`, matching the exact 4-byte heap
 * region the sanitizer report points at). For `final_size == 4`,
 * `final_size - 5` underflows... no -- both are `size_t`/`int`
 * additions here computed as plain pointer arithmetic with a small
 * negative displacement (`-1`), landing the read one byte BEFORE the
 * start of the `final` heap allocation: a CWE-127 buffer under-read
 * driven entirely by an unchecked "assume the buffer is at least N
 * bytes" offset. The fix adds a `final_size >= 5` guard before the
 * call.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... READ of size 1 ... located 1
 * bytes to the left of a 4-byte region" -- the identical diagnostic
 * quoted in the upstream commit message -- inside the strncmp-style
 * comparison reached from the `StringEqualN(final + final_size - 5,
 * "\\s*", 3)` call below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdbool.h>

/* Simplified stand-in for libntech's StringSafeCompareN() /
 * StringEqualN() (libutils/string_lib.c): both ultimately defer to a
 * bounded strncmp()-style comparison on whatever pointer they are
 * handed, with no way to validate it lies within its source
 * allocation. */
static int StringSafeCompareN(const char *a, const char *b, size_t n)
{
    return strncmp(a, b, n);
}

static int StringEqualN(const char *a, const char *b, size_t n)
{
    return StringSafeCompareN(a, b, n) == 0;
}

typedef enum {
    INSERT_MATCH_TYPE_IGNORE_LEADING,
    INSERT_MATCH_TYPE_IGNORE_TRAILING
} InsertMatchType;

/* --- BEFORE (vulnerable) snippet begins: cf-agent/files_editline.c, MatchPolicy() --- */
static bool
match_policy_ignore_trailing(char **finalp, size_t final_size,
                              InsertMatchType opt)
{
    char *final = *finalp;

    if (opt == INSERT_MATCH_TYPE_IGNORE_TRAILING)
    {
        /* CWE-127: nothing guarantees final_size >= 5 here; for a
         * short `final` (e.g. final_size == 4, matching the real
         * ASan-caught allocation), `final + final_size - 5` points
         * one byte before the start of the `final` heap buffer. */
        if (!StringEqualN(final + final_size - 5, "\\s*", 3))
        {
            const size_t work_size = final_size + 3;
            char *work = calloc(1, work_size);
            strcpy(work, final);

            char *sp;
            for (sp = work + work_size - 2; (sp > work) && isspace((int)*sp); sp--)
                ;
            *++sp = '\0';
            snprintf(final, final_size, "%s\\s*", work);
            free(work);
        }
    }
    return true;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A short policy fragment (3 chars + NUL) -- exactly the
     * final_size == 4 case the real ASan report was triggered with. */
    size_t final_size = 4;
    char *final = malloc(final_size);
    strcpy(final, "ab");

    match_policy_ignore_trailing(&final, final_size,
                                  INSERT_MATCH_TYPE_IGNORE_TRAILING);

    printf("final=%s\n", final);
    free(final);
    return 0;
}
