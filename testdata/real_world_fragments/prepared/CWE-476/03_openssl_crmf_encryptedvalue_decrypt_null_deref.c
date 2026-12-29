/*
 * Repo: openssl
 * Commit: 11df4e2ae04fe3f3207aa79b461b6ed90e5f6bce
 * CVE: CVE-2026-42767
 * Original file: crypto/crmf/crmf_lib.c
 * Original function: OSSL_CRMF_ENCRYPTEDVALUE_decrypt()
 *
 * Bug: enc->symmAlg->parameter (an ASN1_TYPE holding the cipher IV) can
 * legitimately be absent/NULL in attacker-supplied CRMF EncryptedValue
 * structures. It was passed to ASN1_TYPE_get_octetstring() without a NULL
 * check, dereferencing it internally.
 *
 * Rebuild note (benchmark fix): the first version omitted both halves of the
 * evidence. Added (a) the decoder behaviour for an ASN1_OPT field (an absent
 * optional field is left NULL - modelled by decode_algor()), and (b) the callee
 * body: ASN1_TYPE_get_octetstring() reads a->type, i.e. dereferences its first
 * argument (real code: crypto/asn1/a_type.c). The vulnerable lines are verbatim.
 */
#include <stdlib.h>

typedef struct EVP_CIPHER EVP_CIPHER;
struct EVP_CIPHER { int iv_len; };
static int EVP_CIPHER_get_iv_length(const EVP_CIPHER *c) { return c->iv_len; }

typedef struct ASN1_TYPE ASN1_TYPE;
struct ASN1_TYPE {
    int type;
    unsigned char *octets;
    int len;
};

typedef struct X509_ALGOR X509_ALGOR;
struct X509_ALGOR {
    void *algorithm;
    ASN1_TYPE *parameter; /* ASN1_OPT in the template: NULL when absent */
};

typedef struct CRMF_ENCRYPTEDVALUE CRMF_ENCRYPTEDVALUE;
struct CRMF_ENCRYPTEDVALUE {
    X509_ALGOR *symmAlg;
};

#define OPENSSL_malloc(n) malloc(n)
#define OPENSSL_free(p) free(p)
#define ERR_raise(a, b) ((void)0)
#define ERR_LIB_CRMF 0
#define CRMF_R_MALFORMED_IV 0

/* Optional field decoding: absent parameter stays NULL. */
static void decode_algor(X509_ALGOR *alg, int parameter_present)
{
    alg->algorithm = NULL;
    alg->parameter = NULL;
    if (parameter_present) {
        alg->parameter = (ASN1_TYPE *)malloc(sizeof(ASN1_TYPE));
        if (alg->parameter != NULL) {
            alg->parameter->type = 4;
            alg->parameter->octets = NULL;
            alg->parameter->len = 0;
        }
    }
}

/* Callee: dereferences its first argument unconditionally. */
static int ASN1_TYPE_get_octetstring(const ASN1_TYPE *a, unsigned char *data, int max_len)
{
    if (a->type != 4)
        return -1;
    (void)data;
    return max_len < a->len ? max_len : a->len;
}

static int OSSL_CRMF_ENCRYPTEDVALUE_decrypt(CRMF_ENCRYPTEDVALUE *enc, EVP_CIPHER *cipher)
{
    unsigned char *iv = NULL;
    int ret = 0;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if ((iv = OPENSSL_malloc(EVP_CIPHER_get_iv_length(cipher))) == NULL)
        goto end;
    if (ASN1_TYPE_get_octetstring(enc->symmAlg->parameter, iv,
            EVP_CIPHER_get_iv_length(cipher))
        != EVP_CIPHER_get_iv_length(cipher)) {
        ERR_raise(ERR_LIB_CRMF, CRMF_R_MALFORMED_IV);
        goto end;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    ret = 1;
end:
    OPENSSL_free(iv);
    return ret;
}

int reproduce_bug(void)
{
    X509_ALGOR alg;
    CRMF_ENCRYPTEDVALUE enc;
    EVP_CIPHER cipher = { 16 };

    decode_algor(&alg, /*parameter_present=*/0); /* attacker omits the IV */
    enc.symmAlg = &alg;
    return OSSL_CRMF_ENCRYPTEDVALUE_decrypt(&enc, &cipher);
}
