/*
 * Repo: openssl
 * Commit: 51d1800e95283a8beec85152e35e3634dab8dd82
 * CVE: CVE-2026-9076
 * Original file: crypto/cms/cms_pwri.c (function kek_unwrap_key)
 *
 * Same underlying bug as prepared/CWE-126/08_openssl_cms_pwri_checkbyte_overread.c
 * (this commit was mined independently for both the "overread" and
 * "underread-adjacent small-allocation" angle in the source corpus).
 * BEFORE (vulnerable): tmp[1..6] are read unconditionally from a tmp buffer
 * only guaranteed to be inlen >= 2*blocklen bytes; for blocklen in {1,2,3}
 * that is as small as 2-6 bytes, so the check-byte reads run past the end
 * of the allocation.
 */
#include <stdlib.h>
#include <stddef.h>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;

int EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX *ctx);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                       const unsigned char *in, int inl);

static int kek_unwrap_key(unsigned char *out, size_t *outlen,
    const unsigned char *in, size_t inlen,
    EVP_CIPHER_CTX *ctx)
{
    int blocklen = EVP_CIPHER_CTX_get_block_size(ctx);
    unsigned char *tmp;
    int outl, rv = 0;

    if (blocklen <= 0)
        return 0;

    if (inlen < 2 * (size_t)blocklen) {
        /* too small */
        return 0;
    }

    if ((tmp = OPENSSL_malloc(inlen)) == NULL)
        return 0;

    if (!EVP_DecryptUpdate(ctx, tmp, &outl, in, (int)inlen))
        goto err;

    /* Check check bytes */
    if (((tmp[1] ^ tmp[4]) & (tmp[2] ^ tmp[5]) & (tmp[3] ^ tmp[6])) != 0xff) {
        /* Check byte failure */
        goto err;
    }

    rv = 1;
err:
    OPENSSL_free(tmp);
    (void)out; (void)outlen;
    return rv;
}
