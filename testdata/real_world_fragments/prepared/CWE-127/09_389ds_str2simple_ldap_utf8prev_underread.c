/*
 * Repo: 389ds/389-ds-base
 * Commit: 6bb1ccc8a48bba049f6cca1058374bf5efd3841b ("Issue 7547 - Heap
 * buffer overflow in ldap_utf8prev()")
 * CVE: CVE-2026-11787
 * Original file: ldap/servers/slapd/str2filter.c
 * Original function: str2simple()
 *
 * Bug: str2simple() parses an LDAP search-filter component looking for
 * its '=' separator with `s = strchr(str, '=')`. It checked only that
 * '=' was found somewhere in the string, never that it wasn't the very
 * FIRST character (i.e. that `s != str`). It then calls
 * `LDAP_UTF8DEC(s)` -- a macro that reassigns `s` to the start of the
 * PREVIOUS UTF-8 character by walking `s` backward over `10xxxxxx`
 * continuation bytes via `ldap_utf8prev()`. When the filter component is
 * exactly `"=..."` (or any string beginning with '='), `s == str`
 * already points at the first byte of the allocated string, so this
 * decrement walks `s` to `str - 1` (and further back, one byte at a
 * time, if a stray high-bit byte happens to sit just before the
 * allocation) -- a heap buffer over-read strictly before the start of
 * the buffer, reachable by any LDAP client able to submit a search
 * filter (e.g. `(=foo)`). Fixed by rejecting `s == str` (and, for a
 * related case, a `'='` immediately preceded by a non-ASCII/high-bit
 * byte) before ever calling `LDAP_UTF8DEC()`.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

struct slapi_filter {
    int f_choice;
};

/* Simplified stand-in for the real ldap_utf8prev(): walks backward over
 * UTF-8 continuation bytes with NO lower-bound check, exactly like the
 * real implementation -- it trusts its caller never invokes it already
 * sitting at the first byte of the buffer. */
static char *ldap_utf8prev(char *p)
{
    do {
        --p;                       /* CWE-127: no check against buffer start */
    } while ((*p & 0xc0) == 0x80);
    return p;
}
#define LDAP_UTF8DEC(p) ((p) = ldap_utf8prev(p))
#define LDAP_UTF8INC(p) ((p) += 1)

/* --- BEFORE (vulnerable) snippet begins --- */
static struct slapi_filter *
str2simple(char *str)
{
    struct slapi_filter *f;
    char *s;
    char *value;

    if ((s = strchr(str, '=')) == NULL) {
        return NULL;
    }
    value = s;
    LDAP_UTF8INC(value);
    LDAP_UTF8DEC(s);            /* if s == str (filter is "=...") this
                                  * reads/derefs bytes before str[0] */

    f = (struct slapi_filter *)calloc(1, sizeof(struct slapi_filter));
    if (f == NULL)
        return NULL;

    switch (*s) {               /* *s already an out-of-bounds read here */
    case '<':
        f->f_choice = 1;
        break;
    case '>':
        f->f_choice = 2;
        break;
    case '~':
        f->f_choice = 3;
        break;
    default:
        f->f_choice = 0;
        break;
    }
    return f;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(int argc, char *argv[])
{
    /* An LDAP search filter component of "=foo" places '=' at str[0],
     * so strchr() returns s == str and the LDAP_UTF8DEC(s) above walks
     * off the front of this heap allocation. */
    char *filter_component = strdup(argc > 1 ? argv[1] : "=foo");
    struct slapi_filter *f = str2simple(filter_component);
    printf("parsed filter choice=%d\n", f ? f->f_choice : -1);
    free(f);
    free(filter_component);
    return 0;
}
