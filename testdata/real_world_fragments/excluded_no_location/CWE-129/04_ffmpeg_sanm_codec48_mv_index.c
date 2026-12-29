/*
 * Repo: FFmpeg
 * Commit: d618577747e20c3aa179bd4b429910c77ec12b60
 * CVE: none
 * Original file: libavcodec/sanm.c (function codec48_block)
 *
 * BEFORE (vulnerable): opcodes 0xF9/0xFC read an 8-bit per-subblock
 * motion-vector index `opc` straight from the bitstream and use it to index
 * the c37_mv[] motion-vector table as c37_mv[opc*2] / c37_mv[opc*2+1]. The
 * table only has 255 valid entries (indices 0-254); a bitstream byte value
 * of 255 reads one motion-vector entry past the end of c37_mv[].
 */
#include <stdint.h>

typedef struct GetByteContext GetByteContext;

static const int16_t c37_mv[255 * 2] = { 0 };

uint8_t bytestream2_get_byteu(GetByteContext *gb);
int c48_invalid_mv(int x, int y, int w, int h, int size, int mvofs);

static void codec48_block(GetByteContext *gb, int x, int y, int w,
                          int aligned_height)
{
    int i, k;
    uint8_t opc;
    int mvofs;

    for (i = 0; i < 8; i += 4) {
        for (k = 0; k < 8; k += 4) {
            opc =  bytestream2_get_byteu(gb);
            mvofs = c37_mv[opc * 2] + (c37_mv[opc * 2 + 1] * w);
            if (c48_invalid_mv(x+k, y+i, w, aligned_height, 4, mvofs))
                continue;
        }
    }
}
