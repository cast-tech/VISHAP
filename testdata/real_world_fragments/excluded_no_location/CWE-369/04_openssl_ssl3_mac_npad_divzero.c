/*
 * Repo: openssl
 * Commit: 624efd2ba6f1dabdcdecf17c77bd206c421efdaf
 * CVE: none
 * Original file: ssl/record/methods/ssl3_meth.c (function ssl3_mac)
 *
 * BEFORE (vulnerable) snippet: t = EVP_MD_CTX_get_size(hash) was only
 * rejected when strictly negative; a zero-size digest passes the check and
 * "npad = (48 / md_size) * md_size;" divides by md_size (== t), a
 * divide-by-zero.
 */

typedef struct evp_md_ctx_st EVP_MD_CTX;

int EVP_MD_CTX_get_size(const EVP_MD_CTX *ctx);

int ssl3_mac_fragment(EVP_MD_CTX *hash)
{
    int t;
    int md_size;
    int npad;

    t = EVP_MD_CTX_get_size(hash);
    if (t < 0)
        return 0;
    md_size = t;
    npad = (48 / md_size) * md_size;
    return npad;
}
