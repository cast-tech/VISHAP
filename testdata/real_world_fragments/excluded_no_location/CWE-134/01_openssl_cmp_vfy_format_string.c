/*
 * Repo: openssl
 * Commit: a7e5a6eea8fd3ccca6b6fbba031a5fbf8a3d93b4
 * CVE: CVE-2026-63073
 * Original file: crypto/cmp/cmp_vfy.c (function ossl_cmp_msg_check_update)
 *
 * BEFORE (vulnerable) snippet: peer-controlled sender DN string is passed
 * directly as the *format* argument to ERR_raise_data() instead of as a
 * "%s" data argument.
 */

typedef struct X509_name_st X509_NAME;

int check_name(void *ctx, int x, const char *label, X509_NAME *actual,
               const char *label2, X509_NAME *expected);
char *X509_NAME_oneline(X509_NAME *name, char *buf, int len);
void OPENSSL_free(void *ptr);
void ERR_raise_data(int lib, int reason, const char *fmt, ...);

#define ERR_LIB_CMP 1
#define CMP_R_UNEXPECTED_SENDER 100

int cmp_check_update_fragment(void *ctx, X509_NAME *actual_sender,
                               X509_NAME *expected_sender)
{
    char *str;

    if (!check_name(ctx, 0, "sender DN field", actual_sender,
            "expected sender", expected_sender)) {
        str = X509_NAME_oneline(actual_sender, NULL, 0);
        ERR_raise_data(ERR_LIB_CMP, CMP_R_UNEXPECTED_SENDER,
            str != NULL ? str : "<unknown>");
        OPENSSL_free(str);
        return 0;
    }
    return 1;
}
