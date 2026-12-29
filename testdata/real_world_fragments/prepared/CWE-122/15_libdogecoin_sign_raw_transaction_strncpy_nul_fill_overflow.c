/*
 * Repo: dogecoinfoundation/libdogecoin
 * Commit: 98c5f5ab69a0ec7000495fb50881e44ee42df868 ("transaction: fix
 * heap overflow in sign_raw_transaction in-place write")
 * CVE: none
 * Original file: src/transaction.c
 * Original function: sign_raw_transaction()
 *
 * Bug: sign_raw_transaction() signs a transaction and writes the
 * signed, hex-encoded result back into the CALLER's own
 * `incomingrawtx` buffer, in place:
 *
 *     size_t signed_len = strlen(signed_tx_hex);
 *     if (signed_len >= TO_UINT8_HEX_BUF_LEN) { ... return false; }
 *     strncpy(incomingrawtx, signed_tx_hex, TO_UINT8_HEX_BUF_LEN - 1);
 *     incomingrawtx[TO_UINT8_HEX_BUF_LEN - 1] = '\0';
 *
 * `TO_UINT8_HEX_BUF_LEN` is 200001 -- the library's own maximum
 * transaction hex length. `strncpy(dst, src, n)` is NOT "copy up to n
 * bytes of src": when `src` is shorter than `n` (as it almost always
 * is -- `signed_len` was just checked to be LESS than
 * `TO_UINT8_HEX_BUF_LEN`), strncpy NUL-PADS the destination out to
 * the full count `n`. So this call always writes exactly
 * `TO_UINT8_HEX_BUF_LEN - 1` (200000) bytes into `incomingrawtx`,
 * regardless of how short the actual signed transaction is. The
 * in-place contract only requires the caller's buffer to be large
 * enough for the INPUT transaction (plus the modest growth signing
 * adds) -- callers that size `incomingrawtx` that way (as the
 * cffi/Go/JS language bindings do, rather than pre-sizing to the
 * library's absolute maximum) get a CWE-122 heap-based buffer
 * overflow write on every call, corrupting the heap and aborting the
 * host process on entirely valid input. The fix copies only
 * `signed_len + 1` bytes with `memcpy()` instead.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... WRITE of size 200000" inside
 * `strncpy`, matching the upstream report's "ASan before: WRITE of
 * size 200000 in strncpy at transaction.c:605", from the
 * `strncpy(incomingrawtx, signed_tx_hex, TO_UINT8_HEX_BUF_LEN - 1);`
 * call below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define TO_UINT8_HEX_BUF_LEN 200001

/* --- BEFORE (vulnerable) snippet begins: src/transaction.c, sign_raw_transaction() --- */
static bool
sign_raw_transaction_writeback(char *incomingrawtx, const char *signed_tx_hex)
{
    size_t signed_len = strlen(signed_tx_hex);
    if (signed_len >= TO_UINT8_HEX_BUF_LEN) {
        printf("signed tx too large (max 100 kB)\n");
        return false;
    }
    /* CWE-122: strncpy() NUL-pads the destination out to the full
     * TO_UINT8_HEX_BUF_LEN - 1 count whenever signed_tx_hex is
     * shorter than that (which it always is here) -- writing 200000
     * bytes into `incomingrawtx` regardless of the caller's actual
     * buffer size. */
    strncpy(incomingrawtx, signed_tx_hex, TO_UINT8_HEX_BUF_LEN - 1);
    incomingrawtx[TO_UINT8_HEX_BUF_LEN - 1] = '\0';
    return true;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Mirrors the regression test added by the fix: an in-place
     * caller buffer sized to the (short) unsigned input transaction
     * plus modest headroom for signature growth -- exactly how the
     * language bindings size it -- not to TO_UINT8_HEX_BUF_LEN. */
    const char *unsigned_hex = "0100000001abcdefabcdefabcdefabcdefabcdef";
    size_t in_len = strlen(unsigned_hex);
    size_t scratch = in_len + 256; /* ample for signature growth */

    char *incomingrawtx = malloc(scratch + 1);
    memcpy(incomingrawtx, unsigned_hex, in_len + 1);

    /* A short, realistic signed-transaction hex result. */
    const char *signed_tx_hex = "0100000001abcdefabcdefabcdefabcdefabcdef"
                                 "ffff0000ffff01000000";

    sign_raw_transaction_writeback(incomingrawtx, signed_tx_hex);

    printf("incomingrawtx=%s\n", incomingrawtx);
    free(incomingrawtx);
    return 0;
}
