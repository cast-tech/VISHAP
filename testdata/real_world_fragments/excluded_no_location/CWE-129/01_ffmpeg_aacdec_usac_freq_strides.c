/*
 * Repo: FFmpeg
 * Commit: c2364e92229ac33b07ae5158f51f4a08fdb0288c
 * CVE: none (OSS-Fuzz, AV_CODEC_ID_AAC_LATM_fuzzer)
 * Original file: libavcodec/aac/aacdec_usac_mps212.c (function get_freq_strides)
 *
 * BEFORE (vulnerable): freq_strides[0..data_bands] is filled from
 * bitstream-derived band boundaries with no clamp on each entry's value.
 * The array is later indexed/used as band boundaries assuming values stay
 * within a valid bit-width range; unclamped out-of-range values lead to an
 * out-of-array access downstream.
 */
#include <stdint.h>

static int get_freq_strides(int16_t *freq_strides, int band_stride,
                            int start_band, int end_band)
{
    int data_bands = (end_band - start_band - 1) / band_stride + 1;

    freq_strides[0] = start_band;
    for (int i = 1; i <= data_bands; i++)
        freq_strides[i] = freq_strides[i - 1] + band_stride;

    int offs = 0;
    while (freq_strides[data_bands] > end_band) {
        if (offs < data_bands)
            offs++;
        for (int i = offs; i <= data_bands; i++) {
            freq_strides[i]--;
        }
    }

    return data_bands;
}
