/*
 * Repo: openssl
 * Commit: f2cfe1e8da4845223ddd1ab54e960465ef129628
 * CVE: none
 * Original file: crypto/ec/ecp_s390x_nistp.c
 *   (functions ecdsa_s390x_nistp_sign_sig, ecdsa_s390x_nistp_verify_sig)
 *
 * BEFORE (vulnerable): the original diff only shows the function preamble
 * (no dgstlen < 0 rejection) -- the markdown source explicitly notes the
 * downstream size/offset computation that consumes dgstlen is "not shown".
 * The `off = sizeof(param) - dgstlen;` / `memcpy` lines below are a
 * plausible RECONSTRUCTION of that downstream usage based on the commit's
 * own description ("used to size/index a fixed-size param buffer and
 * compute copy offsets"), not verbatim source. This is flagged here for
 * transparency; see MANIFEST.json note for this file.
 */

#include <string.h>

typedef struct ec_key_st EC_KEY;
typedef struct ec_group_st EC_GROUP;
typedef struct bignum_st BIGNUM;

const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key);
const BIGNUM *EC_GROUP_get0_order(const EC_GROUP *group);
const BIGNUM *EC_KEY_get0_private_key(const EC_KEY *key);

#define ERR_LIB_EC 1
#define EC_R_MISSING_PARAMETERS 100
void ERR_raise(int lib, int reason);

static void *ecdsa_s390x_nistp_sign_sig(const unsigned char *dgst, int dgstlen,
    const BIGNUM *r,
    EC_KEY *eckey,
    unsigned int fc, int len)
{
    const EC_GROUP *group;
    const BIGNUM *order;
    const BIGNUM *privkey;
    unsigned char param[128];
    int off;

    group = EC_KEY_get0_group(eckey);
    order = EC_GROUP_get0_order(group);
    privkey = EC_KEY_get0_private_key(eckey);
    if (group == NULL || order == NULL || privkey == NULL) {
        ERR_raise(ERR_LIB_EC, EC_R_MISSING_PARAMETERS);
        return NULL;
    }

    /* reconstructed downstream sink (see file header note) */
    off = sizeof(param) - dgstlen;
    memcpy(param + off, dgst, dgstlen);

    return (void *)1;
}
