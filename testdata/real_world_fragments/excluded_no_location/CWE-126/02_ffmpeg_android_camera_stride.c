/*
 * Repo: FFmpeg
 * Commit: ae981e6f0e664e9a23e8cf9b838dad0eafea00a4
 * CVE: none
 * Original file: libavdevice/android_camera.c (function match_video_size)
 *
 * BEFORE (vulnerable): ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS is a
 * flat int32_t[n*4] array (4 values per stream-configuration tuple), and
 * available_configs.count reports the TOTAL element count (n*4), not the
 * tuple count n. The loop below iterates `count` times while indexing
 * `i * 4 + {0,3}`, i.e. it reads up to 3 tuples' worth of int32_t past the
 * end of the metadata array.
 */
#include <stdint.h>

typedef struct AVFormatContext {
    void *priv_data;
} AVFormatContext;

typedef struct AndroidCameraCtx {
    void *camera_metadata;
} AndroidCameraCtx;

typedef union ACameraMetadataData {
    int32_t *i32;
} ACameraMetadataData;

typedef struct ACameraMetadata_const_entry {
    uint32_t count;
    ACameraMetadataData data;
} ACameraMetadata_const_entry;

#define ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS 0x10000

int ACameraMetadata_getConstEntry(void *metadata, uint32_t tag,
                                   ACameraMetadata_const_entry *entry);

static void match_video_size(AVFormatContext *avctx)
{
    AndroidCameraCtx *ctx = avctx->priv_data;
    ACameraMetadata_const_entry available_configs;
    int found = 0;

    ACameraMetadata_getConstEntry(ctx->camera_metadata,
                                  ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS,
                                  &available_configs);

    for (int i = 0; i < available_configs.count; i++) {
        int32_t input = available_configs.data.i32[i * 4 + 3];
        int32_t format = available_configs.data.i32[i * 4 + 0];
        if (input && format)
            found = 1;
    }
    (void)found;
}
