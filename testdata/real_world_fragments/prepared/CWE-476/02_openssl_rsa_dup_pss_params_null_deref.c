/*
 * Repo: openssl
 * Commit: a226dc352037f98d579c506b2815f9191324af27
 * CVE: none
 * Original file: crypto/rsa/rsa_backend.c
 * Original function: ossl_rsa_dup()
 *
 * Bug: RSA_PSS_PARAMS_dup() can return NULL on allocation failure. The code
 * unconditionally dereferenced dupkey->pss->maskGenAlgorithm right after,
 * without checking whether the dup succeeded.
 */

typedef struct RSA_PSS_PARAMS RSA_PSS_PARAMS;
struct RSA_PSS_PARAMS {
    void *maskGenAlgorithm;
    void *maskHash;
};

typedef struct RSA RSA;
struct RSA {
    RSA_PSS_PARAMS *pss;
};

static int ossl_rsa_dup(const RSA *rsa, RSA *dupkey)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (rsa->pss != NULL) {
        dupkey->pss = RSA_PSS_PARAMS_dup(rsa->pss);
        if (rsa->pss->maskGenAlgorithm != NULL
            && dupkey->pss->maskGenAlgorithm == NULL) {
            dupkey->pss->maskHash = ossl_x509_algor_mgf1_decode(rsa->pss->maskGenAlgorithm);
            if (dupkey->pss->maskHash == NULL)
                goto err;
        }
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return 1;
err:
    return 0;
}
