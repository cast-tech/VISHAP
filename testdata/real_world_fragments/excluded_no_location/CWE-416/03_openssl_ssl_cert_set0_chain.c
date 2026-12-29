/*
 * Source: openssl
 * Commit: 4379d5ce782d4cc83840db7b7b66e18d325dfd3e
 * CVE: none
 * Original file: ssl/ssl_cert.c (BEFORE / vulnerable ssl_cert_set0_chain())
 *
 * Bug: the old certificate chain cpk->chain is freed via
 * sk_X509_pop_free() BEFORE each certificate in the new `chain` is validated
 * via ssl_security_cert(). If validation fails partway through, the function
 * returns 0 with cpk->chain still pointing at the just-freed
 * STACK_OF(X509) -- any subsequent read of cpk->chain (e.g. the next
 * handshake attempt, or a getter) dereferences freed memory.
 *
 * NOTE: within this function itself, cpk->chain is not re-dereferenced
 * after the free on the early-return path (the dangling read happens in
 * later, unrelated code that reads cpk->chain after this function has
 * returned). Faithful to the original diff; an intraprocedural
 * free-then-use checker may not flag a line inside this function.
 */

typedef struct x509_st X509;
typedef struct stack_st_X509 STACK_OF_X509;

typedef struct cert_pkey_st {
    STACK_OF_X509 *chain;
} CERT_PKEY;

typedef struct cert_st {
    CERT_PKEY *key;
} CERT;

typedef struct ssl_st {
    CERT *cert;
} SSL;

typedef struct ssl_ctx_st {
    CERT *cert;
} SSL_CTX;

int ssl_cert_set0_chain(SSL *s, SSL_CTX *ctx, STACK_OF_X509 *chain)
{
    int i, r;
    CERT_PKEY *cpk = s ? s->cert->key : ctx->cert->key;

    if (!cpk)
        return 0;

    sk_X509_pop_free(cpk->chain, X509_free); /* old chain freed here */

    for (i = 0; i < sk_X509_num(chain); i++) {
        r = ssl_security_cert(s, ctx, sk_X509_value(chain, i), 0, 0);
        if (r != 1) {
            /* cpk->chain still points at the memory just freed above */
            return 0;
        }
    }

    cpk->chain = chain;
    return 1;
}
