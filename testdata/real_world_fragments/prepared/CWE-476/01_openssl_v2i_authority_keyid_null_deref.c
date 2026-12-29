/*
 * Repo: openssl
 * Commit: 31f7e4eb7a907fb4e6b8ec577400801b93d46e7b
 * CVE: none (found by the x509v3 fuzzer)
 * Original file: crypto/x509/v3_akid.c
 * Original function: v2i_AUTHORITY_KEYID()
 *
 * Bug: X509V3_EXT_d2i() can return NULL on malformed input or allocation
 * failure. The result (ikeyid) is passed straight to ASN1_STRING_length()
 * without a NULL check below, causing a NULL dereference.
 *
 * This is a minimal standalone extraction of the vulnerable block, wrapped
 * in a plausible function signature (the original is a static helper deep
 * inside AUTHORITY_KEYID synthesis; only the fields/calls actually touched
 * by the snippet are declared here).
 */

typedef struct X509 X509;
typedef struct X509_EXTENSION X509_EXTENSION;
typedef struct ASN1_OCTET_STRING ASN1_OCTET_STRING;

static int v2i_AUTHORITY_KEYID(X509 *issuer_cert, int same_issuer, int ss)
{
    int i;
    X509_EXTENSION *ext = NULL;
    ASN1_OCTET_STRING *ikeyid = NULL;

    /* --- BEFORE (vulnerable) snippet begins --- */
    i = X509_get_ext_by_NID(issuer_cert, NID_subject_key_identifier, -1);
    if (i >= 0 && (ext = X509_get_ext(issuer_cert, i)) != NULL
        && !(same_issuer && !ss)) {
        ikeyid = X509V3_EXT_d2i(ext);
        if (ASN1_STRING_length(ikeyid) == 0) /* indicating "none" */ {
            ASN1_OCTET_STRING_free(ikeyid);
            ikeyid = NULL;
        }
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return ikeyid != NULL;
}
