/*
 * Repo: OpenSC/OpenSC
 * Commit: 489886724fbd06a4a19d1e1e274434b73716a5ff
 *   ("pkcs15-tccardos: Avoid negative indexing")
 * CVE: none
 * Original file: src/libopensc/pkcs15-tccardos.c
 * Original function: parse_EF_CardInfo()
 *
 * Bug: parse_EF_CardInfo() reads the smart card's "EF_CardInfo1" file
 * into a fixed 256-byte stack buffer `info1`, with `info1_len` set by
 * read_file() to however many bytes the card actually returned --
 * potentially anywhere from 0 up to 256, entirely at the (possibly
 * malicious/emulated) card's discretion. It then reads a 4-byte
 * "number of private keys" field from the LAST 4 bytes of whatever
 * was returned, indexed off the END of the buffer using `info1_len`:
 *
 *     key_num = ((unsigned int) info1[info1_len-1])
 *             | (((unsigned int) info1[info1_len-2]) << 8)
 *             | (((unsigned int) info1[info1_len-3]) << 16)
 *             | (((unsigned int) info1[info1_len-4]) << 24);
 *
 * The BEFORE code only checked `r != SC_SUCCESS` from read_file(),
 * never that `info1_len >= 4`. `info1_len` is a `size_t`
 * (unsigned); if the card returns fewer than 4 bytes (0-3), each of
 * `info1_len-1` .. `info1_len-4` underflows to a huge value near
 * SIZE_MAX. Since pointer arithmetic wraps modulo the address space,
 * `info1 + (size_t)-1` is exactly `info1 - 1` -- so this reads 1, 2,
 * 3, and 4 bytes BEFORE the start of the `info1` array, not merely
 * past its end. Fixed by rejecting `info1_len < 4` right after the
 * read, before this indexing is ever reached.
 */
#include <stdint.h>
#include <string.h>

#define MAX_INFO1_SIZE 256
typedef unsigned char u8;

/* --- BEFORE (vulnerable) snippet begins: pkcs15-tccardos.c:parse_EF_CardInfo() --- */
static unsigned int
get_key_num(const u8 *info1, size_t info1_len)
{
    /* CWE-127: info1_len comes straight from how many bytes the card
     * returned (0..256, entirely card-controlled) and was never
     * checked to be >= 4 before being used to index 4 bytes back from
     * the "end" of the buffer -- when info1_len < 4 this underflows
     * and reads before info1[0]. */
    return ((unsigned int) info1[info1_len-1])
         | (((unsigned int) info1[info1_len-2]) << 8)
         | (((unsigned int) info1[info1_len-3]) << 16)
         | (((unsigned int) info1[info1_len-4]) << 24);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    u8 info1[MAX_INFO1_SIZE];
    memset(info1, 0x41, sizeof(info1));

    /* A card (or malicious card emulator) that returns only 2 bytes
     * for EF_CardInfo1, well under the 4 this code unconditionally
     * indexes back from. */
    size_t info1_len = 2;

    unsigned int key_num = get_key_num(info1, info1_len);
    return (int)(key_num & 0xff);
}
