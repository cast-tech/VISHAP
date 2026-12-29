/*
 * Repo: openssl
 * Commit: 06be6fb05f52a124eea8e5c4673d2475e34d0df8
 * CVE: none
 * Original file: crypto/ec/ec_lib.c (function EC_GROUP_new_from_params)
 *
 * Same underlying bug as prepared/CWE-126/07_openssl_ec_lib_generator_overread.c,
 * included here for the buffer-underread/zero-length angle: a zero-length
 * generator octet string passes the type check (data_size is never
 * validated) and buf[0] is read from an empty allocation.
 */
#include <stddef.h>

#define OSSL_PARAM_OCTET_STRING 1
#define EC_R_INVALID_GENERATOR 1
#define ERR_LIB_EC 1
#define OSSL_PKEY_PARAM_EC_GENERATOR "pub"

typedef struct ossl_param_st {
    int data_type;
    size_t data_size;
    void *data;
} OSSL_PARAM;

typedef struct ec_group_st EC_GROUP;

const OSSL_PARAM *OSSL_PARAM_locate_const(const OSSL_PARAM *params, const char *key);
void ERR_raise(int lib, int reason);

static EC_GROUP *EC_GROUP_new_from_params(const OSSL_PARAM params[])
{
    const OSSL_PARAM *ptmp;
    const unsigned char *buf;
    int compressed_form;

    /* generator base point */
    ptmp = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_GENERATOR);
    if (ptmp == NULL
        || ptmp->data_type != OSSL_PARAM_OCTET_STRING) {
        ERR_raise(ERR_LIB_EC, EC_R_INVALID_GENERATOR);
        goto err;
    }

    buf = ptmp->data;
    compressed_form = buf[0] & 0x01;
    (void)compressed_form;

    return (EC_GROUP *)1;
err:
    return NULL;
}
