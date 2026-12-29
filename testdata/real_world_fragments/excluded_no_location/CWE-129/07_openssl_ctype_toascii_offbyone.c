/*
 * Repo: openssl
 * Commit: 53c9c524161524ccbdb99b56a26fb14cabb47104
 * CVE: none (found by cppcheck)
 * Original file: crypto/ctype.c (functions ossl_toascii, ossl_fromascii)
 *
 * BEFORE (vulnerable): the upper-bound check uses `c > 256` before indexing
 * the 256-entry os_toascii/os_toebcdic translation tables (after adjusting
 * negative c up by 256). Because the check uses `>` instead of `>=`, an
 * input value of exactly 256 slips through and indexes one element past the
 * end of the translation table.
 */
#define EOF (-1)

static const unsigned char os_toascii[256] = { 0 };
static const unsigned char os_toebcdic[256] = { 0 };

int ossl_toascii(int c)
{
    if (c < -128 || c > 256 || c == EOF)
        return c;
    /*
     * Adjust negatively signed characters.
     */
    if (c < 0)
        c += 256;
    return os_toascii[c];
}

int ossl_fromascii(int c)
{
    if (c < -128 || c > 256 || c == EOF)
        return c;
    if (c < 0)
        c += 256;
    return os_toebcdic[c];
}
