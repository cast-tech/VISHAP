/*
 * Repo: FFmpeg
 * Commit: 5ae49ddaa447bb4fba287f92ca508caba399ffbd
 * CVE: none (found by Mateusz "j00ru" Jurczyk and Gynvael Coldwind)
 * Original file: libavcodec/xxan.c (function xan_unpack)
 *
 * BEFORE (vulnerable): the LZ77-style unpacker checks the back-reference
 * distance `back` against the destination END (dest + size + size2 >
 * dest_end) but never against how far the copy would reach BEFORE the start
 * of the destination buffer (orig_dest). A large `back` value with a small
 * `dest - orig_dest` causes av_memcpy_backptr() to read/copy from before
 * orig_dest.
 *
 * The bitstream reads that compute `size`, `size2` and `back` are elided in
 * the original (marked "..." in the commit) -- reconstructed here as opaque
 * helper calls returning attacker-influenced values, preserving the missing
 * lower-bound check exactly as in the real bug.
 */
#include <stdint.h>
#include <string.h>

static int get_size(const uint8_t **src, uint8_t opcode);
static int get_size2(const uint8_t **src, uint8_t opcode);
static int get_back(const uint8_t **src, uint8_t opcode);

static void av_memcpy_backptr(uint8_t *dst, int back, int size)
{
    for (int i = 0; i < size; i++)
        dst[i] = dst[i - back];
}

static void bytestream_get_buffer(const uint8_t **src, uint8_t *dst, int size)
{
    memcpy(dst, *src, size);
    *src += size;
}

static int xan_unpack(uint8_t *dest, const int dest_len,
                      const uint8_t *src, const int src_len)
{
    uint8_t opcode;
    int size;
    uint8_t *orig_dest = dest;
    const uint8_t *src_end = src + src_len;
    const uint8_t *dest_end = dest + dest_len;

    while (dest < dest_end) {
        opcode = *src++;

        if (opcode < 0xe0) {
            int size2, back;

            size = get_size(&src, opcode);
            size2 = get_size2(&src, opcode);
            back = get_back(&src, opcode);

            if (src + size > src_end || dest + size + size2 > dest_end)
                return -1;
            bytestream_get_buffer(&src, dest, size);
            dest += size;
            av_memcpy_backptr(dest, back, size2);
            dest += size2;
        } else {
            break;
        }
    }
    return dest - orig_dest;
}
