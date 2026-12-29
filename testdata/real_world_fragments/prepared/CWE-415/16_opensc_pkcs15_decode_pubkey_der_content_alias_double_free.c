/*
 * Repo: OpenSC/OpenSC
 * Commit: 638a5007a5d240d6fa901aa822cfeef94fe36e85
 *   ("pkcs15-pubkey.c: Avoid double-free")
 * CVE: none
 * Original file: src/libopensc/pkcs15-pubkey.c
 * Original function: sc_pkcs15_decode_pukdf_entry()
 *
 * Bug: while decoding a PKCS#15 public-key directory entry from a
 * smart card, the function keeps a local pointer directly aliased to
 * the object's own embedded DER buffer:
 *
 *     struct sc_pkcs15_der *der = &obj->content;   // q = &p->field; (alias)
 *     ...
 *     sc_format_asn1_entry(asn1_rsakey_value_choice + 1,
 *                          &der->value, &der->len, 0);   // ASN.1 decoder
 *                                                          // may fill it in
 *
 * On any decode error, the shared error path frees the buffer through
 * this alias:
 *
 *     err:
 *         if (r < 0) {
 *             sc_pkcs15_free_pubkey_info(info);
 *             if (der->len)
 *                 free(der->value);   // frees obj->content.value in place
 *         }
 *
 * `der` is not a copy -- `der->value` and `der->len` ARE
 * `obj->content.value` and `obj->content.len` (same storage, through
 * the alias). The BEFORE code frees `der->value` but never resets
 * `obj->content.value`/`obj->content.len`, so `obj->content` is left
 * holding a stale, non-zero-length reference to memory that was just
 * freed. When the caller later tears the object down through its
 * normal destructor path -- which frees `obj->content.value` again
 * whenever `obj->content.len` is nonzero -- that second, independent
 * free operates on the exact same already-freed pointer: a double
 * free reached purely through the alias never being invalidated on
 * this one error path. Fixed by also NULLing `obj->content.value` and
 * zeroing `obj->content.len` right after the free.
 */
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char *value; size_t len; } sc_pkcs15_der_t;
typedef struct { sc_pkcs15_der_t content; } sc_pkcs15_object_t;

/* --- BEFORE (vulnerable) snippet begins: pkcs15-pubkey.c --- */
static int
sc_pkcs15_decode_pukdf_entry(sc_pkcs15_object_t *obj, int decode_failed)
{
    int r = 0;
    sc_pkcs15_der_t *der = &obj->content; /* alias: der->value IS
                                              obj->content.value */

    der->value = malloc(16);
    der->len = 16;

    if (decode_failed)
        r = -1; /* simulates an ASN.1 decode error */

    if (r < 0) {
        /* CWE-415: frees the aliased buffer but never clears
         * obj->content.value/len -- the alias's origin is left
         * pointing at freed memory. */
        if (der->len)
            free(der->value);
    }

    return r;
}

/* The object's normal destructor: independently frees
 * obj->content.value whenever obj->content.len is still nonzero,
 * exactly as OpenSC's real pkcs15 object teardown does. */
static void
sc_pkcs15_free_object(sc_pkcs15_object_t *obj)
{
    if (obj->content.len)
        free(obj->content.value); /* double free if the decode-error
                                      path above never reset this */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    sc_pkcs15_object_t obj;
    memset(&obj, 0, sizeof(obj));

    sc_pkcs15_decode_pukdf_entry(&obj, /*decode_failed=*/1);
    sc_pkcs15_free_object(&obj); /* double free: obj.content.value was
                                     already freed above, but
                                     obj.content.len is still 16 */
    return 0;
}
