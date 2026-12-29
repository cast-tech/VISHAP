/*
 * Repo: openssl
 * Commit: 73c5668a968bd47262ef8acd96d18c044b97d550
 * CVE: none
 * Original file: providers/implementations/macs/kmac_prov.c
 *   (functions kmac_setkey, kmac_init)
 *
 * BEFORE (vulnerable) snippet: EVP_MD_get_block_size() was only rejected
 * when strictly negative (w < 0 / t < 0); a block size of 0 was accepted
 * and later used as a divisor/modulus inside bytepad()'s padding-length
 * computation (not shown here -- see kmac_bytepad_encode_key_fragment
 * below for a representative divisor use consistent with the commit
 * description).
 */

#include <stddef.h>

typedef struct evp_md_st EVP_MD;
struct kmac_data_st { int digest; };

const EVP_MD *ossl_prov_digest_md(void *d);
int EVP_MD_get_block_size(const EVP_MD *md);

#define KMAC_MIN_KEY 4
#define KMAC_MAX_KEY 66
#define ERR_LIB_PROV 1
#define PROV_R_INVALID_KEY_LENGTH 100
#define PROV_R_INVALID_DIGEST_LENGTH 101
void ERR_raise(int lib, int reason);

int kmac_setkey_fragment(struct kmac_data_st *kctx, const unsigned char *key,
                          size_t keylen)
{
    const EVP_MD *digest = ossl_prov_digest_md(&kctx->digest);
    int w = EVP_MD_get_block_size(digest);

    if (keylen < KMAC_MIN_KEY || keylen > KMAC_MAX_KEY) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return 0;
    }
    if (w < 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST_LENGTH);
        return 0;
    }
    return 1;
}

int kmac_init_fragment(struct kmac_data_st *kctx)
{
    int t;
    size_t block_len;

    t = EVP_MD_get_block_size(ossl_prov_digest_md(&kctx->digest));
    if (t < 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST_LENGTH);
        return 0;
    }
    block_len = t;
    return (int)block_len;
}

/*
 * Reconstructed representative sink (not verbatim from the diff, which
 * doesn't show bytepad()'s body): the commit description states block_len
 * is "later used as a divisor/modulus inside bytepad()'s padding-length
 * computation". This mirrors that shape so the missing "<= 0" check above
 * has a concrete division to flow into.
 */
int kmac_bytepad_len_fragment(size_t block_len, size_t datalen)
{
    return (int)(block_len * ((datalen + block_len - 1) / block_len));
}
