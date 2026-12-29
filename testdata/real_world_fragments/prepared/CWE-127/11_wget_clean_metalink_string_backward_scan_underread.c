/*
 * Repo: gnuwget/wget (GitLab mirror: gitlab.com/gnuwget/wget)
 * Commit: 37a40fcb450153f69537c7cbc2a7a4fb0b6f7826 ("src/metalink.c
 * (clean_metalink_string): Fix buffer underflow")
 * CVE: CVE-2026-58469
 * Original file: src/metalink.c
 * Original function: clean_metalink_string()
 *
 * Bug: clean_metalink_string() trims leading/trailing whitespace from
 * a Metalink-supplied URL string in place. It first advances `beg`
 * past any leading whitespace; if the string is all whitespace, `beg`
 * stops at the string's terminating NUL (still in-bounds). It then
 * sets `end = beg` and scans forward for a '\r'/'\n' or the NUL. If it
 * lands on the NUL (no line break found), it assumes there must be
 * *some* trailing whitespace to trim and walks `end` backward with
 * `while ((c = *(end - 1)) && (c is whitespace)) end--;` -- with no
 * check that `end` has not walked back past `beg` (let alone past the
 * start of the allocation). For an all-whitespace Metalink URL, `beg`
 * and `end` both start at the NUL terminator; the backward scan keeps
 * matching whitespace bytes all the way down through index 0, and on
 * its next iteration reads `*(end - 1)` with `end == 0`, i.e.
 * `*(str - 1)` -- one byte before the start of the heap allocation
 * `*str`. A malicious server can trigger this by serving a Metalink
 * document containing a whitespace-only URL. Fixed by bounding the
 * backward scan with `end > beg` and switching to `isspace()`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static char *xmemdup0(const char *s, size_t n)
{
    char *p = malloc(n + 1);
    if (p) {
        memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static void
clean_metalink_string (char **str)
{
  int c;
  size_t len;
  char *new, *beg, *end;

  if (!str || !*str)
    return;

  beg = *str;

  while ((c = *beg) && (c == '\n' || c == '\r' || c == '\t' || c == ' '))
    beg++;

  end = beg;

  /* To not truncate a string containing spaces, search the first '\r'
     or '\n' which hypothetically marks the end of the string.  */
  while ((c = *end) && (c != '\r') && (c != '\n'))
    end++;

  /* If we are at the end of the string, search the first legit
     character going backward.  */
  if (*end == '\0')
    while ((c = *(end - 1)) && (c == '\n' || c == '\r' || c == '\t' || c == ' '))
      end--;                 /* no `end > beg` bound: can walk to str-1
                                 and beyond -- CWE-127 underread */

  len = end - beg;

  new = xmemdup0 (beg, len);
  free (*str);
  *str = new;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A Metalink <url> element consisting only of whitespace: beg and
     * end both converge on the NUL terminator, and the backward scan
     * then reads before the start of the heap block. */
    char *url = malloc(4);
    memcpy(url, "   ", 4); /* three spaces + NUL */

    clean_metalink_string(&url);
    printf("cleaned url: '%s'\n", url ? url : "(null)");
    free(url);
    return 0;
}
