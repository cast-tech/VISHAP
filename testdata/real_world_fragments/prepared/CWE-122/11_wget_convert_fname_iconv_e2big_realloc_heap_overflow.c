/*
 * Repo: gnuwget/wget (GitLab mirror: gitlab.com/gnuwget/wget)
 * Commit: c2640fe5171c59f87c58dc9fcb195b2d18b010ee ("src/url.c
 * (convert_fname): fix heap buffer overflow on E2BIG retry")
 * CVE: CVE-2026-58471
 * Original file: src/url.c
 * Original function: convert_fname()
 *
 * Bug: convert_fname() repeatedly calls iconv() to transcode a
 * server-supplied filename from the remote encoding to the local
 * locale, growing the output buffer with realloc() whenever iconv()
 * fails with E2BIG (output buffer full, more input remains). On each
 * E2BIG retry it computed `done = len;` -- the FULL CAPACITY of the
 * buffer iconv() was just working with -- instead of the number of
 * bytes iconv() had *actually* written so far (which is `len - outlen`,
 * since iconv() reports how much output space is left unused in
 * `outlen` when it stops). It then reallocated to
 * `len = outlen = done + inlen * 2` and repositioned the output cursor
 * with `s = converted_fname + done`. Because `done` overestimates the
 * true write offset by however many bytes of the old buffer iconv()
 * left unused, the freshly computed `outlen` -- the space the code
 * tells the NEXT iconv() call it has available starting at `s` -- also
 * overestimates the buffer's true remaining capacity by that same
 * amount. iconv() then trusts `outlen` and keeps writing believing it
 * has more room than the realloc()'d buffer actually has, walking off
 * the end of the heap allocation: a server-controlled filename
 * requiring character-set conversion (needing more than one E2BIG
 * growth round) triggers a heap buffer overflow purely from the
 * client's own encoding-conversion bookkeeping. Fixed by tracking the
 * true `used = s - converted_fname` bytes written and deriving the new
 * `outlen` from the buffer's real remaining space, `len - used`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef int my_iconv_t;

/* Deterministic stand-in for the real iconv(3): expands every input
 * byte into 3 output bytes (standing in for a genuinely
 * space-expanding transcoding, e.g. a single-byte encoding into a
 * wide one), consuming from *inbuf and *inbytesleft and producing into
 * *outbuf and *outbytesleft with the same partial-progress semantics
 * as the real call: it converts whole characters until there is no
 * longer room for the next one, then stops and fails with E2BIG,
 * leaving *outbuf and *outbytesleft reflecting only what was actually
 * written -- exactly the contract convert_fname()'s (buggy)
 * bookkeeping below fails to honor. A NULL inbuf models the
 * shift-state "flush" call iconv() is also invoked with. */
static size_t my_iconv(my_iconv_t cd, char **inbuf, size_t *inbytesleft,
                        char **outbuf, size_t *outbytesleft)
{
    (void)cd;
    if (inbuf == NULL || *inbuf == NULL)
        return 0; /* flush: nothing pending in this simplified model */
    while (*inbytesleft > 0) {
        if (*outbytesleft < 3) { errno = E2BIG; return (size_t)-1; }
        (*outbuf)[0] = **inbuf;
        (*outbuf)[1] = '#';
        (*outbuf)[2] = '#';
        *outbuf += 3;
        *outbytesleft -= 3;
        (*inbuf)++;
        (*inbytesleft)--;
    }
    return 0;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static char *
convert_fname (char *fname)
{
  my_iconv_t cd = 0;
  size_t len, done, inlen, outlen;
  char *s;
  char *converted_fname;

  inlen = strlen (fname);
  len = outlen = inlen * 2;
  converted_fname = s = malloc (outlen + 1);
  done = 0;

  for (;;)
    {
      if (my_iconv (cd, &fname, &inlen, &s, &outlen) == 0
          && my_iconv (cd, NULL, NULL, &s, &outlen) == 0)
        {
          *(converted_fname + len - outlen - done) = '\0';
          break;
        }
      else if (errno == E2BIG) /* Output buffer full */
        {
          done = len;                      /* BUG: should be len - outlen,
                                             * the bytes actually written */
          len = outlen = done + inlen * 2;  /* outlen now overstates the
                                             * true remaining space past
                                             * `s` by (old len - old
                                             * outlen)'s complement */
          converted_fname = realloc (converted_fname, outlen + 1);
          s = converted_fname + done;
          /* CWE-122: the next my_iconv() call believes it has `outlen`
           * bytes free at `s`, but the buffer was only grown to
           * outlen+1 bytes TOTAL and `s` already sits `done` bytes into
           * it -- true remaining space is (outlen+1) - done, far less
           * than `outlen`. iconv() writes past the allocation's end. */
        }
      else
        {
          free (converted_fname);
          return fname;
        }
    }

  return converted_fname;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A 5-byte server-supplied filename: the initial `inlen * 2` guess
     * (10 bytes) is not enough room for a 3-bytes-per-character
     * expansion (15 bytes needed), forcing one E2BIG growth round --
     * exactly the retry path that miscalculates `outlen` and lets the
     * second my_iconv() call write past the reallocated buffer's end. */
    char fname[] = "abcde";
    char *converted = convert_fname(fname);
    printf("converted: %p\n", (void *)converted);
    free(converted);
    return 0;
}
