/*
 * Repo: openssl
 * Commit: 9f81ef9c0b6f3f9b3a091c5c40af52fb3f8556e3
 * CVE: none
 * Original file: providers/implementations/kdfs/pkcs12kdf.c
 *   (function pkcs12kdf_derive)
 *
 * BEFORE (vulnerable) snippet: ui (digest size) was only rejected when
 * strictly negative; a digest legitimately returning 0 slips through and
 * is later used (via v/u) as a divisor in "Slen = v * ((saltlen + v - 1) / v)".
 */

#include <stddef.h>

typedef struct evp_md_st EVP_MD;

int EVP_MD_get_block_size(const EVP_MD *md);
int EVP_MD_get_size(const EVP_MD *md);
void *OPENSSL_malloc(size_t sz);

#define ERR_LIB_PROV 1
#define PROV_R_INVALID_DIGEST_SIZE 100
void ERR_raise(int lib, int reason);

int pkcs12kdf_derive_fragment(const EVP_MD *md_type, size_t saltlen)
{
    int ui, vi;
    size_t u, v, Slen;
    unsigned char *D, *Ai, *B;

    vi = EVP_MD_get_block_size(md_type);
    ui = EVP_MD_get_size(md_type);
    if (ui < 0 || vi <= 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST_SIZE);
        goto end;
    }
    u = (size_t)ui;
    v = (size_t)vi;
    D = OPENSSL_malloc(v);
    Ai = OPENSSL_malloc(u);
    B = OPENSSL_malloc(v + 1);
    Slen = v * ((saltlen + v - 1) / v);
    (void)D; (void)Ai; (void)B; (void)Slen;
    return 1;
end:
    return 0;
}
