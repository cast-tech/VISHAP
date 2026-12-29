/*
 * Repo: openssl
 * Commit: c054a6d45dab1bbe38e1c89518e40ba9a9660baa
 * CVE: none (found by Guido Vranken's cryptofuzz)
 * Original file: crypto/ec/ec2_oct.c (function ec_GF2m_simple_oct2point)
 *
 * BEFORE (vulnerable) snippet: for hybrid-form point encodings, when x == 0
 * the modular division field_div(group, yxi, y, x, ctx) (~ y / x) is called
 * unconditionally, which is a division by zero for legitimate x == 0
 * curve points.
 */

typedef struct bignum_st BIGNUM;
typedef struct bn_ctx_st BN_CTX;

typedef struct ec_method_st {
    int (*field_div)(void *group, BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_CTX *ctx);
} EC_METHOD;

typedef struct ec_group_st {
    const EC_METHOD *meth;
} EC_GROUP;

int BN_is_odd(const BIGNUM *a);

#define POINT_CONVERSION_HYBRID 6
#define EC_F_EC_GF2M_SIMPLE_OCT2POINT 1
#define EC_R_INVALID_ENCODING 100
void ECerr(int func, int reason);

int ec_GF2m_simple_oct2point_fragment(EC_GROUP *group, BIGNUM *yxi,
                                       BIGNUM *y, BIGNUM *x, BN_CTX *ctx,
                                       int y_bit, int form)
{
    if (form == POINT_CONVERSION_HYBRID) {
        if (!group->meth->field_div(group, yxi, y, x, ctx))
            goto err;
        if (y_bit != BN_is_odd(yxi)) {
            ECerr(EC_F_EC_GF2M_SIMPLE_OCT2POINT, EC_R_INVALID_ENCODING);
            goto err;
        }
    }
    return 1;
err:
    return 0;
}
