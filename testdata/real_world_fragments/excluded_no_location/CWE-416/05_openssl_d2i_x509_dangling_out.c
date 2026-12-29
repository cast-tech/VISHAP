/*
 * Source: openssl
 * Commit: 66ddc0759a435672f1c48b856a0968e7f6e35a82
 * CVE: none
 * Original file: crypto/x509/x_x509.c (BEFORE / vulnerable fragment of
 * d2i_X509())
 *
 * Bug: d2i_X509() accepts an optional output parameter a/*a (cert). If
 * ossl_x509v3_cache_extensions() fails after cert was populated in-place
 * into *a, the code frees cert via X509_free(cert) but leaves the caller's
 * *a still pointing at that now-freed X509. Any caller that (per the
 * documented contract for passing non-NULL a) continues to use its original
 * pointer on failure dereferences freed memory.
 *
 * NOTE: faithful to the original diff -- within this function itself, *a is
 * not re-dereferenced after the free (the dangling read happens in the
 * CALLER of d2i_X509 after it returns). An intraprocedural free-then-use
 * checker will likely not flag a line inside this function; included for
 * corpus completeness / to test that expectation.
 */

typedef struct x509_st X509;

X509 *d2i_x509_cache_fragment(X509 *cert, X509 **a, int free_on_error)
{
    if (cert != NULL && a != NULL) { /* then cert == *a */
        if (!ossl_x509v3_cache_extensions(cert)) {
            if (free_on_error)
                X509_free(cert); /* *a (== cert) is now dangling */
            cert = NULL;
        }
    }
    return cert;
}
