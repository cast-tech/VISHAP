/*
 * Repo: FFmpeg
 * Commit: cfc2633c7531a03c1f8578dec3e23d89a11e71b4
 * CVE: none (OSS-Fuzz, BSF_TRACE_HEADERS_fuzzer)
 * Original file: libavcodec/cbs_jpeg_syntax_template.c (function huffman_table)
 *
 * BEFORE (vulnerable): each per-length code count L[i] is individually
 * bounded to 0..224 via the real code's `us()` bitstream-read macro, but
 * nothing bounds the RUNNING TOTAL `ij` used to index the fixed uint8_t
 * V[224] array as the per-length counts are consumed. An attacker can make
 * the L[i] values sum to more than 224, indexing V[] out of bounds.
 *
 * The original uses this project's CBS `u()`/`us()` bitstream-read macros
 * (which both read a bounded value AND assign it into the named field in
 * one call); those are rewritten here as an explicit read + field write so
 * the actual array write (the bug) is literal C rather than hidden inside a
 * project-specific macro -- the missing bound check on `ij` before the
 * V[ij] write is preserved exactly.
 */
#include <stdint.h>

#define AVERROR_INVALIDDATA (-1)

typedef struct JPEGRawHuffmanTable {
    uint8_t L[16];
    uint8_t V[224];
} JPEGRawHuffmanTable;

typedef struct RWContext RWContext;
typedef struct CodedBitstreamContext CodedBitstreamContext;

static int read_bits(RWContext *rw, int n);

static int huffman_table(CodedBitstreamContext *ctx, RWContext *rw,
                          JPEGRawHuffmanTable *current)
{
    int i, j, ij;
    int Tc, Th;

    Tc = read_bits(rw, 4);
    Th = read_bits(rw, 4);

    for (i = 0; i < 16; i++)
        current->L[i] = (uint8_t)read_bits(rw, 8);

    ij = 0;
    for (i = 0; i < 16; i++) {
        for (j = 0; j < current->L[i]; j++) {
            current->V[ij] = (uint8_t)read_bits(rw, 8);
            ++ij;
        }
    }

    (void)Tc; (void)Th;
    return 0;
}
