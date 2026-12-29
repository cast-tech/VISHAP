/*
 * Repo: FFmpeg
 * Commit: 8765b36a526ba1e9698e060f9bcd646f3dfeeaf4
 * CVE: none
 * Original file: libavformat/matroskaenc.c
 *
 * BEFORE (vulnerable): mkv_write_track_video() sizes its stack-allocated
 * EBML element array via the EBML_WRITER(max_nb_elems) macro
 * (expands to `EbmlElement elements[max_nb_elems];`), using a sum of
 * per-feature element-count constants plus a trailing fudge factor of 8.
 * A later change added 4 more elements that can be written into this
 * structure without updating that fudge factor, so the array is
 * undersized by 4 - later ebml_writer_add_*() calls write one element
 * past the end of the stack array. Fixed upstream by bumping the
 * trailing constant from 8 to 12.
 *
 * The EBML_WRITER macro and its real MAX_*_ELEMS constants (2, 1, 20, 6)
 * and EbmlElement/EbmlWriter struct layouts were looked up directly from
 * the real file (libavformat/matroskaenc.c:120-159) to preserve the
 * exact undersized-by-4 arithmetic; unrelated fields/logic were trimmed.
 */

#include <stdint.h>

#define MAX_FIELD_ORDER_ELEMS      2
#define MAX_STEREO_MODE_ELEMS      1
#define MAX_VIDEO_COLOR_ELEMS      20
#define MAX_VIDEO_PROJECTION_ELEMS 6

typedef int EbmlType;

typedef struct EbmlElement {
    uint32_t id;
    EbmlType type;
    unsigned length_size;
    uint64_t size;
    union {
        uint64_t uint;
        int64_t  sint;
        double   f;
        const char    *str;
        const uint8_t *bin;
    } priv;
} EbmlElement;

typedef struct EbmlWriter {
    unsigned nb_elements;
    int      current_master_element;
    EbmlElement *elements;
} EbmlWriter;

/* Vulnerable expansion: trailing fudge constant is 8, but the real
 * maximum number of elements later written into this structure by
 * ebml_writer_add_*() calls is (2 + 1 + 20 + 6) + 12 = 41, not
 * (2 + 1 + 20 + 6) + 8 = 37 - a 4-element stack-array overflow. */
#define EBML_WRITER(max_nb_elems) \
     EbmlElement elements[max_nb_elems]; \
     EbmlWriter writer = (EbmlWriter){ .elements = elements, \
                                       .current_master_element = -1 }

typedef struct AVFormatContext AVFormatContext;
typedef struct MatroskaMuxContext MatroskaMuxContext;
typedef struct AVStream AVStream;
typedef struct AVCodecParameters {
    int width;
    int height;
} AVCodecParameters;
typedef struct AVIOContext AVIOContext;
typedef struct AVDictionaryEntry AVDictionaryEntry;
typedef struct AVPacketSideData AVPacketSideData;

static int mkv_write_track_video(AVFormatContext *s, MatroskaMuxContext *mkv,
                                 const AVStream *st, const AVCodecParameters *par,
                                 AVIOContext *pb)
{
    const AVDictionaryEntry *tag;
    int display_width_div = 1, display_height_div = 1;
    uint8_t color_space[4], projection_private[20];
    const AVPacketSideData *sd;
    EBML_WRITER(MAX_FIELD_ORDER_ELEMS + MAX_STEREO_MODE_ELEMS      +
                MAX_VIDEO_COLOR_ELEMS + MAX_VIDEO_PROJECTION_ELEMS + 8);
    int cropped_width = par->width, cropped_height = par->height;
    int ret;

    return 0;
}
