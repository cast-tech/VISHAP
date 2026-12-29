/*
 * Repo: OpenSC/OpenSC
 * Commit: a5f0dde0282201fd287bb645d79e90f42f3cc040
 *   ("coolkey: Avoid reading uninitialized memory from response
 *   buffer", reported by Alex Kelchin)
 * CVE: none
 * Original file: src/libopensc/card-coolkey.c
 * Original function: coolkey_rsa_op()
 *
 * Bug: after a CoolKey card round-trips an RSA "compute crypt" APDU
 * whose result fits in a single response, coolkey_rsa_op() decodes a
 * 2-byte, card-supplied length header from the FRONT of its local
 * response buffer `buf`, then trusts it as the number of result bytes
 * to copy out:
 *
 *     out_length = bebytes2ushort(buf);
 *     if (out_length > sizeof buf - 2) {
 *         r = SC_ERROR_WRONG_LENGTH;
 *         goto done;
 *     }
 *     out_length = MIN(out_length, max_out_len);
 *     memcpy(out, buf + 2, out_length);
 *
 * The bound checked, `sizeof buf - 2`, is the STATIC CAPACITY of the
 * `buf` array -- not `buf_len`, the number of bytes the card's
 * transceive actually returned THIS time (recorded a few lines
 * earlier as `buf_len = crypt_out_len_p`). A card can respond with a
 * length header claiming, say, 100 result bytes while the physical
 * APDU response it actually sent back was only 6 bytes long. Because
 * `out_length` is only checked against the buffer's total capacity
 * (well over 100), the check passes, and `memcpy(out, buf + 2, 100)`
 * copies far more bytes than the transceive wrote into `buf` -- the
 * remainder is whatever uninitialized stack garbage was already
 * sitting in `buf` when the function was entered. Fixed by comparing
 * `out_length` against `buf_len` (the actual received length) instead
 * of the buffer's static capacity.
 */
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define BUF_CAP 256
#define MIN(a, b) ((a) < (b) ? (a) : (b))

static size_t bebytes2ushort(const unsigned char *b)
{
    return ((size_t)b[0] << 8) | b[1];
}

/* --- BEFORE (vulnerable) snippet begins: card-coolkey.c:coolkey_rsa_op() --- */
static int
coolkey_rsa_op_copy_result(unsigned char *buf, size_t buf_len,
                            unsigned char *out, size_t max_out_len)
{
    size_t out_length;

    if (buf_len < 2)
        return -1;

    /* card-controlled length header, taken from the FRONT of buf --
     * this part WAS actually written by the transceive. */
    out_length = bebytes2ushort(buf);

    /* CWE-457: bounds out_length against the buffer's static
     * capacity, not against buf_len (how many bytes the transceive
     * actually received this time). */
    if (out_length > BUF_CAP - 2)
        return -1;

    out_length = MIN(out_length, max_out_len);
    /* Reads uninitialized stack bytes of buf[] whenever
     * out_length > buf_len - 2. */
    memcpy(out, buf + 2, out_length);
    return (int)out_length;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Deliberately uninitialized: mirrors the real local `u8
     * buf[BUF_CAP]` stack array, which is never memset() before the
     * transceive call fills only its first buf_len bytes. */
    unsigned char buf[BUF_CAP];

    /* Simulates the card's short response: a 2-byte header claiming
     * 100 result bytes follow, but the transceive only actually wrote
     * 6 bytes total into buf (the header plus 4 genuine data bytes). */
    buf[0] = 0x00;
    buf[1] = 100;
    buf[2] = 0xAA; buf[3] = 0xBB; buf[4] = 0xCC; buf[5] = 0xDD;
    size_t buf_len = 6;
    (void)buf_len; /* the BEFORE code never actually consults this */

    unsigned char out[BUF_CAP];
    int r = coolkey_rsa_op_copy_result(buf, buf_len, out, sizeof(out));

    /* Use every copied byte so the uninitialized read cannot be
     * optimized away and is visible to MemorySanitizer. */
    unsigned checksum = 0;
    for (int i = 0; i < r; i++)
        checksum += out[i];

    return (int)(checksum & 0xff);
}
