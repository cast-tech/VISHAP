/*
 * Repo: openssl
 * Commit: f10c7b12c1a8a879b0e06f2ed0d0d3eab0c43edf
 * CVE: none
 * Original file: crypto/store/store_lib.c
 * Original function: OSSL_STORE_delete()
 *
 * Bug: Unlike OSSL_STORE_open_ex(), OSSL_STORE_delete() did not guard
 * against a NULL `uri` argument before copying it into a local buffer with
 * OPENSSL_strlcpy(), causing a NULL dereference inside strlcpy.
 *
 * Rebuild note (benchmark fix): the first version showed only the function.
 * Added the callee body (OPENSSL_strlcpy reads *src, as in crypto/o_str.c) and
 * a caller that passes a NULL uri. The function itself is verbatim from the
 * original (the removed lines after the strchr are unchanged from the source
 * for the vulnerable prefix).
 */
#include <stddef.h>
#include <string.h>

typedef struct OSSL_LIB_CTX OSSL_LIB_CTX;
typedef struct UI_METHOD UI_METHOD;
typedef struct OSSL_PARAM OSSL_PARAM;
typedef struct OSSL_STORE_LOADER OSSL_STORE_LOADER;
struct ossl_passphrase_data_st { int dummy; };

/* Callee: reads its source argument unconditionally. */
static size_t OPENSSL_strlcpy(char *dst, const char *src, size_t size)
{
    size_t l = 0;
    for (; size > 1 && *src; size--) {
        *dst++ = *src++;
        l++;
    }
    if (size)
        *dst = '\0';
    return l + strlen(src);
}

/* --- BEFORE (vulnerable) snippet begins --- */
int OSSL_STORE_delete(const char *uri, OSSL_LIB_CTX *libctx, const char *propq,
    const UI_METHOD *ui_method, void *ui_data,
    const OSSL_PARAM params[])
{
    OSSL_STORE_LOADER *fetched_loader = NULL;
    char scheme[256], *p;
    int res = 0;
    struct ossl_passphrase_data_st pwdata = { 0 };

    OPENSSL_strlcpy(scheme, uri, sizeof(scheme));
    if ((p = strchr(scheme, ':')) != NULL)
        *p++ = '\0';
    else /* We don't work without explicit scheme */
        return 0;

    return res;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int reproduce_bug(void)
{
    const char *uri = NULL; /* caller supplies no URI */
    return OSSL_STORE_delete(uri, NULL, NULL, NULL, NULL, NULL);
}
