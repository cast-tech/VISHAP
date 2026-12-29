/*
 * Repo: openssl
 * Commit: dc2dd9b917eeb7772ff03e2e784cf05e2e6c0e56
 * CVE: none (resolves openssl/openssl#30910)
 * Original file: crypto/pkcs7/pk7_doit.c (function PKCS7_get_issuer_and_serial)
 *
 * BEFORE (vulnerable): PKCS7_get_issuer_and_serial(PKCS7 *p7, int idx) is a
 * public API taking a caller-supplied idx, and only checks the UPPER bound
 * (sk_PKCS7_RECIP_INFO_num(rsk) <= idx) before calling
 * sk_PKCS7_RECIP_INFO_value(rsk, idx). A negative idx (e.g. -1) passes that
 * check and reaches the stack-value lookup with a negative index.
 */
typedef struct PKCS7_RECIP_INFO {
    void *issuer_and_serial;
} PKCS7_RECIP_INFO;

typedef struct PKCS7_SIGNED_AND_ENVELOPED {
    void *recipientinfo;
} PKCS7_SIGNED_AND_ENVELOPED;

typedef struct PKCS7 {
    struct {
        PKCS7_SIGNED_AND_ENVELOPED *signed_and_enveloped;
    } d;
} PKCS7;

int sk_PKCS7_RECIP_INFO_num(void *sk);
PKCS7_RECIP_INFO *sk_PKCS7_RECIP_INFO_value(void *sk, int idx);

static void *PKCS7_get_issuer_and_serial(PKCS7 *p7, int idx)
{
    void *rsk;
    PKCS7_RECIP_INFO *ri;

    rsk = p7->d.signed_and_enveloped->recipientinfo;
    if (rsk == NULL)
        return NULL;
    if (sk_PKCS7_RECIP_INFO_num(rsk) <= idx)
        return NULL;
    ri = sk_PKCS7_RECIP_INFO_value(rsk, idx);
    return ri->issuer_and_serial;
}
