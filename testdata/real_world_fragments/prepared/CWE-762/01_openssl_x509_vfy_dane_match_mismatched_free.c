/*
 * Repo: openssl
 * Commit: ec03fa050b3346997ed9c5fef3d0e16ad7db8177
 * CVE: none
 * Original file: crypto/x509/x509_vfy.c
 * Original function: dane_match()
 *
 * Bug: dane->mcert (an X509 *, a reference-counted object owning internal
 * sub-allocations) was released with the generic OPENSSL_free() instead of
 * the type-specific X509_free(). OPENSSL_free() merely releases the raw
 * block without running X509's destructor logic (refcount decrement,
 * freeing internal fields), corrupting the object's refcounting and leaking
 * everything X509_free() would have released.
 */

typedef struct X509 X509;
struct X509 {
    int references;
};

typedef struct dane_st dane_st;
struct dane_st {
    int mdpth;
    void *mtlsa;
    X509 *mcert;
};

static void OPENSSL_free(void *ptr);
static void X509_up_ref(X509 *x);

static void dane_match_case(dane_st *dane, void *t, X509 *cert, int matched, int depth)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (matched || dane->mdpth < 0) {
        dane->mdpth = depth;
        dane->mtlsa = t;
        OPENSSL_free(dane->mcert);
        dane->mcert = cert;
        X509_up_ref(cert);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}
