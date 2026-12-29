/*
 * Repo: alsa-project/alsa-lib
 * Commit: 536dd6f8affdf5197c12a63a71c92a70b2833cc0 (upstream fix,
 * pulled in by e.g. Debian/deepin's CVE-2026-56109.patch)
 * CVE: CVE-2026-56109
 * Original file: src/conf.c
 * Original functions: parse_def(), parse_defs()
 *
 * Bug: parse_def() parses one "id { ... }" (or "[ ... ]") compound
 * entry of ALSA's textual configuration format, recursing into
 * parse_defs() for the block's body and then calling get_nonwhite()
 * to consume the expected closing '}'/']'. Two related mistakes
 * combine into a double free on malformed, truncated input (the file
 * ends inside a nested compound block):
 *
 *   1. parse_defs() has a special case for running out of input:
 *      `return c == LOCAL_UNEXPECTED_EOF ? 0 : c;` -- i.e. hitting
 *      EOF while scanning a block's body is reported as SUCCESS (0),
 *      not propagated as an error.
 *   2. Back in parse_def(), the `err` returned by that nested
 *      parse_defs() call is never checked. Execution falls straight
 *      through to `c = get_nonwhite(input);`, which (the input truly
 *      being exhausted) returns the same EOF sentinel again. Since
 *      that sentinel is not the expected closing character, the
 *      "unexpected char" branch runs and calls `snd_config_delete(n)`
 *      on the CURRENT node.
 *
 * For a doubly-nested, truncated block ("a { b { <EOF>"), the INNER
 * parse_def() call (for "b") hits this path first and frees the "b"
 * config node -- but does not (and cannot, by itself) remove the now-
 * dangling pointer to it from its parent's ("a"'s) compound children
 * list. Because step (1)'s success code is never checked, the OUTER
 * parse_def() call (for "a") takes the exact same "unexpected char"
 * path for the very same reason and calls `snd_config_delete()` on
 * "a" -- which recursively walks "a"'s children list to free them,
 * finds the STILL-LINKED, already-freed "b" node, and calls
 * `snd_config_delete()` on it a second time: a double free of the
 * same heap allocation, reachable simply by feeding ALSA a
 * maliciously truncated configuration file/string. Fixed by checking
 * `get_nonwhite()`'s return value for negative (EOF) immediately and
 * bailing out via `goto __end` before it can be compared against the
 * expected closing character.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct snd_config snd_config_t;
struct snd_config {
    char *id;
    int is_compound;
    struct snd_config *next;      /* sibling link inside parent's list */
    struct snd_config *children;  /* compound: linked list of children */
};

#define LOCAL_UNEXPECTED_CHAR (-2)
#define TOK_EOF   (-1)
#define TOK_CLOSE '}'

/* Real snd_config_delete(): frees `n`, and if it is a compound,
 * recursively frees every child still linked in its list first. Like
 * the real function, it does NOT unlink itself from wherever some
 * ancestor's list still points at it -- that is the caller's job. */
static void snd_config_delete(snd_config_t *n)
{
    if (n == NULL)
        return;
    if (n->is_compound) {
        snd_config_t *c = n->children;
        while (c != NULL) {
            snd_config_t *next = c->next;
            snd_config_delete(c);
            c = next;
        }
    }
    free(n->id);
    free(n);
}

/* Simplified stand-in for _snd_config_make_add(): allocates a new
 * compound child and links it onto `parent`'s children list. */
static snd_config_t *make_add_child(snd_config_t *parent, const char *id)
{
    snd_config_t *n = (snd_config_t *)calloc(1, sizeof(*n));
    n->id = strdup(id);
    n->is_compound = 1;
    n->next = parent->children;
    parent->children = n;
    return n;
}

/* Stand-in for get_nonwhite() once the malformed, truncated
 * configuration text has genuinely run out: every remaining call
 * returns the same EOF sentinel, indistinguishable from a syntax
 * error unless the caller explicitly checks for it. */
static int get_nonwhite_at_eof(void) { return TOK_EOF; }

static int parse_def(snd_config_t *parent, const char *id, int nested_depth);

/* --- BEFORE (vulnerable) snippet begins --- */
/* Simplified stand-in for parse_defs(): parses a compound block's
 * body. `nested_depth` stands in for "how many more nested compound
 * entries appear before the input runs out". */
static int parse_defs(snd_config_t *n, int nested_depth)
{
    if (nested_depth == 0) {
        int c = get_nonwhite_at_eof();
        return (c == TOK_EOF) ? 0 : c; /* BUG: EOF inside a nested
                                         * block is reported as
                                         * success */
    }
    return parse_def(n, "b", nested_depth - 1);
}

/* Simplified stand-in for parse_def()'s "{"/"[" compound-parsing
 * branch. */
static int parse_def(snd_config_t *parent, const char *id, int nested_depth)
{
    snd_config_t *n = make_add_child(parent, id);
    int err, c;

    err = parse_defs(n, nested_depth);
    /* BUG: `err` is never checked here. Real code goes straight on
     * to ask for the closing '}'/']' and decides purely from THAT
     * character, discarding whatever `err` already reported. */
    c = get_nonwhite_at_eof();     /* input has run out: EOF again */
    if (c != TOK_CLOSE) {
        if (n)
            snd_config_delete(n);  /* CWE-415: frees `n`, but `n`
                                     * stays linked into
                                     * parent->children */
        return LOCAL_UNEXPECTED_CHAR;
    }
    (void)err;
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    snd_config_t root;
    memset(&root, 0, sizeof(root));
    root.is_compound = 1;

    /* A crafted/truncated config text "a { b { " with no closing
     * braces at all: the inner parse_def() call (for "b") frees the
     * "b" node when it hits EOF looking for '}', and -- because its
     * caller never checked the (bogus "success") result of the
     * nested parse_defs() call -- the outer parse_def() call (for
     * "a") independently reaches the same "unexpected char" path and
     * deletes "a", whose children list still references the
     * already-freed "b" node: a double free. */
    parse_def(&root, "a", 1);
    return 0;
}
