/*
 * Repo: OpenSC/OpenSC
 * Commit: 2ca967ab87bf3bdf7cbfe953260ef83110747c41
 *   ("oberthur: Fix possible use of uninitialized variables";
 *   "When parsing of the card provided buffer failed, the
 *   sc_asn1_decode tried to clean up previously possibly allocated
 *   members. The uninitialized variable could cause the driver to
 *   crash." -- found by oss-fuzz, issue 540464822)
 * CVE: none
 * Original file: src/libopensc/card-oberthur.c
 * Original function: write_publickey()
 *
 * Bug: write_publickey() decodes a reassembled DER-encoded RSA public
 * key into a local, PLAIN (not zero-initialized) struct:
 *
 *     struct sc_pkcs15_pubkey_rsa key;
 *     ...
 *     rv = sc_pkcs15_decode_pubkey_rsa(card->ctx, &key, rsa_der, rsa_der_len);
 *     LOG_TEST_RET(card->ctx, rv, "cannot decode public key");
 *
 * `sc_pkcs15_decode_pubkey_rsa()` decodes each RSA component
 * (modulus, then exponent) into `key->modulus`/`key->exponent` in
 * turn via `sc_asn1_decode()`. When `sc_asn1_decode()` fails partway
 * through -- e.g. the modulus INTEGER decodes fine but the exponent
 * is malformed -- its own error-handling path tries to clean up
 * whatever component fields it believes MIGHT already have been
 * allocated, freeing them defensively:
 *
 *     if (key->modulus.data)
 *         free(key->modulus.data);
 *     if (key->exponent.data)
 *         free(key->exponent.data);
 *
 * This defensive cleanup is only safe if every field of `*key` that
 * was not actually populated is reliably NULL. Because the caller's
 * `key` was declared as a plain, non-zero-initialized local, any
 * component the decoder never got around to setting still holds
 * whatever garbage pointer was already on the stack -- so this
 * "cleanup" `free()`s a garbage, never-allocated pointer value,
 * corrupting the heap / crashing the driver. Fixed by changing the
 * declaration to `struct sc_pkcs15_pubkey_rsa key = {0};`, so every
 * unset field is a defined NULL the cleanup path can safely skip.
 */
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char *data; size_t len; } sc_pkcs15_bignum_t;

struct sc_pkcs15_pubkey_rsa {
    sc_pkcs15_bignum_t modulus;
    sc_pkcs15_bignum_t exponent;
};

/* Simulates sc_pkcs15_decode_pubkey_rsa(): decodes the modulus, then
 * fails decoding a malformed exponent, and defensively frees whatever
 * component fields of *key it believes might already be allocated --
 * exactly as the real ASN.1 decoder's error path does. */
static int
sc_pkcs15_decode_pubkey_rsa(struct sc_pkcs15_pubkey_rsa *key, int malformed_exponent)
{
    key->modulus.len = 128;
    key->modulus.data = malloc(128); /* modulus decodes fine */

    if (malformed_exponent) {
        /* Error-handling path: defensively cleans up whichever
         * component fields might already be populated. */
        if (key->modulus.data)
            free(key->modulus.data);
        /* CWE-457: key->exponent.data was NEVER assigned by this
         * function; if the caller's key wasn't zero-initialized, this
         * frees whatever garbage pointer was already on the stack. */
        if (key->exponent.data)
            free(key->exponent.data);
        return -1; /* SC_ERROR_ASN1_OBJECT_NOT_FOUND-equivalent */
    }

    key->exponent.len = 3;
    key->exponent.data = malloc(3);
    return 0;
}

/* --- BEFORE (vulnerable) snippet begins: card-oberthur.c:write_publickey() --- */
static int
write_publickey_decode(int malformed_exponent)
{
    struct sc_pkcs15_pubkey_rsa key; /* CWE-457: not zero-initialized;
                                         key.exponent.data starts out
                                         as indeterminate stack garbage */
    int rv;

    rv = sc_pkcs15_decode_pubkey_rsa(&key, malformed_exponent);
    return rv;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A malformed key whose exponent fails to decode, driving the
     * decoder's own error-cleanup path to free() key.exponent.data --
     * an uninitialized stack value from write_publickey_decode(). */
    return write_publickey_decode(/*malformed_exponent=*/1);
}
