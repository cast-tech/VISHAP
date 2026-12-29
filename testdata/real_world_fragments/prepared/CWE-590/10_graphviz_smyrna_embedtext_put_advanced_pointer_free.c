/*
 * Repo: graphviz/graphviz (GitHub org graphviz/graphviz, mirrored at
 * facsimiles/graphviz)
 * Commit: e0c17caa8fbf1f6275dc7f191b0964fc9d4c56e2 ("smyrna EmbedText:
 * fix free on non-heap pointer")
 * CVE: none (GitLab-tracked, fixes #2687; found by GCC 11.4.0
 * -fsanitize=address while opening an xdot file in the smyrna GUI)
 * Original file: cmd/smyrna/draw.c
 * Original functions: put(), EmbedText()
 *
 * Bug: EmbedText() allocates a buffer sized for the worst-case
 * XML-escaped text, then passes its address into gv_xml_escape() along
 * with a `put` callback used to write each escaped chunk:
 *
 *     char *escaped = calloc(sizeof(char), strlen(text) * sizeof("&#xFFFFFFFF;") + 1);
 *     char **ptr = &escaped;
 *     (void)gv_xml_escape(text, flags, put, ptr);
 *     ...
 *     free(escaped);
 *
 * `put()` receives that SAME `char **` and both writes through it AND
 * advances the pointer it points to, once per character:
 *
 *     static int put(void *buffer, const char *s) {
 *       char **b = buffer;
 *       for (; *s != '\0'; ++s) {
 *         **b = *s;
 *         ++(*b);
 *       }
 *       return 0;
 *     }
 *
 * Every call to `put()` (gv_xml_escape() calls it multiple times, once
 * per literal/escaped chunk of the text) walks `escaped` itself
 * forward by however many characters it wrote, since `ptr` aliases
 * `&escaped` directly rather than a separate cursor variable. By the
 * time `free(escaped)` is reached, `escaped` no longer holds the
 * value `calloc()` returned -- it has been advanced to point somewhere
 * in the MIDDLE of that allocation. `free()` requires being handed
 * exactly the pointer an allocation function returned; an address
 * that is merely an offset into a larger allocation is not that
 * pointer, which is precisely what AddressSanitizer reports as
 * "attempting free on address which was not malloc()-ed" -- the same
 * class of CWE-590 violation as freeing an address into a shared
 * arena's single backing allocation (see the sibling SumatraPDF
 * fragment in this corpus), just reached here through pointer
 * advancement rather than bump-allocator offsets. The fix introduces
 * a SEPARATE cursor variable for `put()` to advance, leaving `escaped`
 * itself untouched so it is still valid to `free()`.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "attempting free on address which was not malloc()-ed",
 * matching the upstream report, at the `free(escaped);` call below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- BEFORE (vulnerable) snippet begins: cmd/smyrna/draw.c, put() --- */
/* see usage in EmbedText */
static int put(void *buffer, const char *s)
{
    char **b = buffer;

    for (; *s != '\0'; ++s) {
        **b = *s;
        ++(*b); /* CWE-590 root cause: advances the caller's own
                    pointer variable in place, not a private cursor */
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* Simplified stand-in for gv_xml_escape(): the real routine inspects
 * each input character and calls the `put` callback with either the
 * literal character or its XML-escaped form; simplified here to a
 * couple of representative multi-character chunks, which still
 * advances the pointer through the buffer exactly like the real
 * multi-call sequence does. */
static void
gv_xml_escape_stub(const char *text, int (*cb)(void *, const char *), void *cb_data)
{
    (void) text;
    cb(cb_data, "Hello, ");
    cb(cb_data, "world!");
}

/* --- BEFORE (vulnerable) snippet begins: cmd/smyrna/draw.c, EmbedText() --- */
static void
EmbedText(const char *text)
{
    /* allocate a buffer large enough to hold the maximum escaped
     * version of the text */
    char *escaped = calloc(sizeof(char),
                            strlen(text) * sizeof("&#xFFFFFFFF;") + 1);
    if (escaped == NULL)
        return;

    /* XML-escape the text */
    char **ptr = &escaped;
    (void) gv_xml_escape_stub(text, put, ptr);

    /* ... real code then builds a font/label from `escaped` here ... */

    /* CWE-590: `escaped` was advanced by every `put()` call above; it
     * no longer holds the value calloc() returned. */
    free(escaped);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    EmbedText("Hello, world!");
    printf("done\n");
    return 0;
}
