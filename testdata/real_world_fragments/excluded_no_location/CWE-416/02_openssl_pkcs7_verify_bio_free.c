/*
 * Source: openssl
 * Commit: f4129fbe3cde786d363510069fe297234f99be8f
 * CVE: CVE-2026-45447
 * Original file: crypto/pkcs7/pk7_smime.c (BEFORE / vulnerable cleanup path
 * of PKCS7_verify())
 *
 * Bug: when indata != NULL, the code calls BIO_pop(p7bio) (unlinks and
 * returns the popped BIO but does not free it) and then
 * BIO_free_all(p7bio) (frees the *whole remaining chain*). Depending on how
 * the chain was constructed, this can end up freeing a BIO the caller still
 * expects to use via `indata`, i.e. mishandled ownership of `indata` across
 * chain teardown.
 *
 * NOTE: the actual dangling-pointer dereference of `indata` happens in the
 * CALLER of PKCS7_verify() after this function returns, not as a literal
 * line inside this function. This fragment is faithful to the historical
 * fix's diff but an intraprocedural "free-then-use" checker will likely NOT
 * flag it, since no explicit re-dereference of a freed pointer appears
 * within this function body.
 */

typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef struct bio_st BIO;
typedef struct stack_st_X509 STACK_OF_X509;

int pkcs7_verify_cleanup(X509_STORE_CTX *cert_ctx, unsigned char *buf,
                          BIO *indata, BIO *p7bio, STACK_OF_X509 *signers)
{
    X509_STORE_CTX_free(cert_ctx);
    OPENSSL_free(buf);
    if (indata != NULL)
        BIO_pop(p7bio);
    BIO_free_all(p7bio); /* may free the BIO the caller still expects via indata */
    sk_X509_free(signers);
    return 0;
}
