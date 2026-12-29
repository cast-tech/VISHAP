/*
 * Repo: openssl
 * Commit: 69b0330a4574609a0b9f3adbef1d68b552b37a01
 * CVE: none
 * Original file: providers/implementations/kdfs/srtpkdf.c
 * (functions kdf_srtpkdf_set_ctx_params, SRTPKDF)
 *
 * BEFORE (vulnerable): kdf_srtpkdf_set_ctx_params() accepts a "salt" octet
 * string of any length via srtpkdf_set_membuf() with no minimum-length
 * check. SRTPKDF() then unconditionally memcpy()s KDF_SRTP_SALT_LEN (14)
 * bytes from that caller-supplied buffer, which may actually be shorter --
 * a heap buffer overread.
 */
#include <string.h>
#include <stddef.h>

#define KDF_SRTP_SALT_LEN 14
#define KDF_SRTP_MAX_SALT_LEN 14
#define KDF_SRTP_IV_LEN 16

typedef struct ossl_param_st {
    unsigned char *key;
    unsigned char *salt;
} OSSL_PARAM_STUB;

typedef struct kdf_srtp_params {
    OSSL_PARAM_STUB *key;
    OSSL_PARAM_STUB *salt;
} KDF_SRTP_PARAMS;

typedef struct kdf_srtp_ctx {
    unsigned char *key;
    size_t key_len;
    unsigned char *salt;
    size_t salt_len;
} KDF_SRTP_CTX;

int srtpkdf_set_membuf(unsigned char **buf, size_t *buflen, void *param);

static int kdf_srtpkdf_set_ctx_params(KDF_SRTP_CTX *ctx, KDF_SRTP_PARAMS p)
{
    if ((p.key != NULL)
        && !srtpkdf_set_membuf(&ctx->key, &ctx->key_len, p.key))
        return 0;

    if ((p.salt != NULL)
        && !srtpkdf_set_membuf(&ctx->salt, &ctx->salt_len, p.salt))
        return 0;

    return 1;
}

/* Reconstructed core of SRTPKDF(): master_salt/iv are fixed-size local
 * work buffers, msalt/salt_len come from the caller-controlled ctx->salt /
 * ctx->salt_len set above (salt_len is hard-coded to KDF_SRTP_SALT_LEN, not
 * derived from the actual, possibly-shorter, ctx->salt_len). */
static int SRTPKDF(KDF_SRTP_CTX *ctx, const unsigned char *msalt)
{
    unsigned char iv[KDF_SRTP_IV_LEN];
    unsigned char master_salt[KDF_SRTP_MAX_SALT_LEN];
    size_t salt_len = KDF_SRTP_SALT_LEN;

    /* set up a couple of work areas for the final logic on the salt */
    memset(iv, 0, KDF_SRTP_IV_LEN);
    memset(master_salt, 0, KDF_SRTP_MAX_SALT_LEN);
    memcpy(master_salt, msalt, salt_len);   /* salt_len == KDF_SRTP_SALT_LEN (14), msalt may be shorter */

    return 1;
}
