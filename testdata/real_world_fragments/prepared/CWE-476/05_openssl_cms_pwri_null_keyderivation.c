/*
 * Repo: openssl
 * Commit: 74245170b5a64b234ac4af27c86a25ec251c8b2a
 * CVE: CVE-2026-42766
 * Original file: crypto/cms/cms_pwri.c
 * Original function: ossl_cms_RecipientInfo_pwri_crypt()
 *
 * Bug: In CMS PasswordRecipientInfo processing, keyDerivationAlgorithm is an
 * OPTIONAL ASN.1 field. `algtmp` (aliasing it) was dereferenced via
 * algtmp->algorithm / algtmp->parameter without checking it was present.
 *
 * Rebuild note (benchmark fix): added the decoder behaviour for an optional
 * field (absent => the pointer stays NULL, modelled by decode_pwri()) and a
 * driver that decodes a message with the field absent. The vulnerable lines are
 * verbatim.
 */
#include <stdlib.h>

typedef struct X509_ALGOR X509_ALGOR;
struct X509_ALGOR {
    void *algorithm;
    void *parameter;
};

typedef struct CMS_PWRI_RECIPIENT_INFO CMS_PWRI_RECIPIENT_INFO;
struct CMS_PWRI_RECIPIENT_INFO {
    X509_ALGOR *keyDerivationAlgorithm; /* ASN1_OPT: NULL when absent */
    unsigned char *pass;
    int passlen;
};

typedef struct CMS_CTX CMS_CTX;
struct CMS_CTX {
    void *libctx;
    void *propq;
};

#define ERR_raise(a, b) ((void)0)
#define ERR_LIB_CMS 0
#define ERR_R_EVP_LIB 0

static int EVP_PBE_CipherInit_ex(void *alg, char *pass, int passlen, void *param,
    void *ctx, int en_de, void *libctx, void *propq)
{
    (void)alg; (void)pass; (void)passlen; (void)param;
    (void)ctx; (void)en_de; (void)libctx; (void)propq;
    return 1;
}

/* Optional field decoding: an absent keyDerivationAlgorithm stays NULL. */
static void decode_pwri(CMS_PWRI_RECIPIENT_INFO *pwri, int kdf_present)
{
    pwri->keyDerivationAlgorithm = NULL;
    if (kdf_present)
        pwri->keyDerivationAlgorithm = (X509_ALGOR *)calloc(1, sizeof(X509_ALGOR));
}

static int ossl_cms_RecipientInfo_pwri_crypt(CMS_PWRI_RECIPIENT_INFO *pwri,
                                              CMS_CTX *cms_ctx,
                                              void *kekctx, int en_de)
{
    X509_ALGOR *algtmp;

    /* --- BEFORE (vulnerable) snippet begins --- */
    algtmp = pwri->keyDerivationAlgorithm;

    /* Finish password based key derivation to setup key in "ctx" */

    if (!EVP_PBE_CipherInit_ex(algtmp->algorithm,
            (char *)pwri->pass, (int)pwri->passlen,
            algtmp->parameter, kekctx, en_de,
            cms_ctx->libctx, cms_ctx->propq)) {
        ERR_raise(ERR_LIB_CMS, ERR_R_EVP_LIB);
        goto err;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return 1;
err:
    return 0;
}

int reproduce_bug(void)
{
    CMS_PWRI_RECIPIENT_INFO pwri;
    CMS_CTX ctx = { NULL, NULL };

    decode_pwri(&pwri, /*kdf_present=*/0); /* attacker omits keyDerivationAlgorithm */
    pwri.pass = NULL;
    pwri.passlen = 0;
    return ossl_cms_RecipientInfo_pwri_crypt(&pwri, &ctx, NULL, 1);
}
