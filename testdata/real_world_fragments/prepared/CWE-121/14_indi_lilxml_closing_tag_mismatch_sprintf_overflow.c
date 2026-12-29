/*
 * Repo: indilib/indi
 * Commit: 96bbd7f564bbb128a129019e44eadd40dd49cff9 ("Fix stack buffer
 * overflow in lilxml error formatting")
 * CVE: CVE-2026-71979 ("INDI indiserver 2.2.4.2 Stack Buffer Overflow
 * via XML Tag Parsing")
 * Original files: libs/indicore/lilxml.cpp (oneXMLchar(),
 * INCLOSETAG state), indiserver/MsgQueue.cpp (readFromFd())
 *
 * Bug: indiserver parses the INDI protocol's XML over a raw TCP
 * socket (port 7624) using a hand-rolled streaming XML parser,
 * lilxml.cpp. Opening- and closing-tag names are accumulated one
 * character at a time into dynamically-grown `String` buffers with
 * NO length limit:
 *
 *     case INCLOSETAG:
 *         if (isTokenChar(0, c))
 *             growString(&lp->endtag, c);   // unbounded, realloc-backed
 *         else if (c == '>') {
 *             if (strcmp(lp->ce->tag.s, lp->endtag.s)) {
 *                 sprintf(ynot, "Line %d: closing tag %s does not match %s",
 *                         lp->ln, lp->endtag.s, lp->ce->tag.s);
 *                 return (-1);
 *             }
 *             ...
 *
 * `ynot` is the caller's fixed-size `char err[1024]` STACK buffer
 * (declared in MsgQueue::readFromFd()). Because `lp->endtag.s` and
 * `lp->ce->tag.s` are themselves unbounded (grown one byte per
 * attacker-supplied XML character, with no cap on tag-name length),
 * a single TCP packet containing a mismatched opening/closing tag
 * pair whose names together exceed ~1000 bytes makes `sprintf()`
 * format MORE bytes than `ynot`'s 1024-byte capacity -- a remotely
 * triggerable, unauthenticated CWE-121 stack buffer overflow that
 * crashes indiserver (and, depending on stack layout, could
 * potentially corrupt the return address). Fixed by bounding every
 * `ynot`-writing call site with `snprintf(ynot, XML_ERROR_SIZE, ...)`
 * instead of raw `sprintf()`.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "stack-buffer-overflow ... WRITE of size 1" into the
 * `err` stack region during the `sprintf()` call below, for a
 * mismatched-tag pair whose combined length exceeds the 1024-byte
 * buffer -- matching the CVE's own description of the trigger
 * exactly ("mismatched tags whose names exceed 1024 bytes").
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XML_ERROR_SIZE 1024

/* Simplified stand-in for lilxml.cpp's growable String: grown one
 * character at a time as the streaming parser consumes attacker-sent
 * XML bytes, with no cap on final length. */
typedef struct {
    char *s;
    int sl; /* length, sans trailing NUL */
    int sm; /* malloced bytes */
} grow_string_t;

static void grow_string_init(grow_string_t *sp)
{
    sp->sm = 64;
    sp->s = malloc((size_t) sp->sm);
    sp->s[0] = '\0';
    sp->sl = 0;
}

static void grow_string_append_char(grow_string_t *sp, int c)
{
    if (sp->sl + 1 >= sp->sm) {
        sp->sm *= 2;
        sp->s = realloc(sp->s, (size_t) sp->sm);
    }
    sp->s[sp->sl++] = (char) c;
    sp->s[sp->sl] = '\0';
}

/* --- BEFORE (vulnerable) snippet begins: libs/indicore/lilxml.cpp,
 * oneXMLchar()'s INCLOSETAG handling --- */
static int
handle_closing_tag(int line_no, const grow_string_t *open_tag,
                    const grow_string_t *end_tag, char ynot[])
{
    if (strcmp(open_tag->s, end_tag->s)) {
        /* CWE-121: open_tag->s / end_tag->s are attacker-controlled,
         * unbounded-length XML tag names; ynot is a fixed-size stack
         * buffer in the caller. */
        sprintf(ynot, "Line %d: closing tag %s does not match %s",
                line_no, end_tag->s, open_tag->s);
        return -1;
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Simulates MsgQueue::readFromFd()'s fixed-size stack buffer,
     * used to receive lilxml's error message. */
    char err[XML_ERROR_SIZE];

    grow_string_t open_tag, end_tag;
    grow_string_init(&open_tag);
    grow_string_init(&end_tag);

    /* A single INDI-protocol TCP packet with a normal opening tag... */
    const char *opening = "defTextVector";
    for (size_t i = 0; opening[i]; i++)
        grow_string_append_char(&open_tag, opening[i]);

    /* ...and a mismatched CLOSING tag whose name is long enough that
     * the combined "Line N: closing tag %s does not match %s"
     * message overflows the 1024-byte err[] buffer -- exactly the
     * CVE-2026-71979 trigger ("mismatched tags whose names exceed
     * 1024 bytes"). */
    for (int i = 0; i < 1100; i++)
        grow_string_append_char(&end_tag, 'A' + (i % 26));

    handle_closing_tag(42, &open_tag, &end_tag, err);

    printf("err=\"%.60s...\"\n", err);

    free(open_tag.s);
    free(end_tag.s);
    return 0;
}
