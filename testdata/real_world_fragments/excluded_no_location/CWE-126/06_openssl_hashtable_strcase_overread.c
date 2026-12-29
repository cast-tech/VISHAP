/*
 * Repo: openssl
 * Commit: f2fbc93bd219d218712045d4c1c7a817235cce41
 * CVE: none
 * Original file: include/internal/hashtable.h (function ossl_ht_strcase)
 *
 * BEFORE (vulnerable): the loop condition checks
 * `src[i] != '\0' && i < len` -- short-circuit evaluation means src[i] is
 * read (and compared) BEFORE `i < len` is checked. When len is smaller than
 * the actual NUL-terminated string length, the loop still dereferences
 * src[len] (and potentially further) on the iteration where i == len.
 */
#define ossl_unused

static int case_adjust = 0x20;

static void ossl_unused ossl_ht_strcase(char *tgt, const char *src, int len)
{
    int i;

    if (src == NULL)
        return;

    for (i = 0; src[i] != '\0' && i < len; i++)
        tgt[i] = case_adjust & src[i];
}
