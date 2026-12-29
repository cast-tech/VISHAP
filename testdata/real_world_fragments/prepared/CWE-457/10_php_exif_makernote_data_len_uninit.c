/*
 * Repo: php/php-src
 * Commit: 8ac6fee8562533a15db90062117210ed28b44fea
 * CVE: CVE-2019-9638
 * Original file: ext/exif/exif.c
 * Original function: exif_process_IFD_in_MAKERNOTE()
 *
 * Bug: exif_process_IFD_in_MAKERNOTE() determines how to interpret a
 * MakerNote IFD's offset field with a switch over the detected camera
 * maker. Most cases explicitly compute `data_len` for that maker's
 * offset scheme. The generic/default case, MN_OFFSET_NORMAL (used when
 * no vendor-specific quirk applies), fell through the switch WITHOUT
 * ever assigning `data_len`. Later code unconditionally uses `data_len`
 * (e.g. to bounds-check how much of the maker-note value buffer may be
 * read), so on the MN_OFFSET_NORMAL path it reads and acts on whatever
 * garbage value happened to be on the stack -- reachable from a crafted
 * JPEG's EXIF MakerNote via exif_read_data()/exif_thumbnail().
 */
#include <stddef.h>

typedef struct {
    unsigned int offset;
} maker_note_type;

#define MN_OFFSET_MAKER   1
#define MN_OFFSET_NORMAL  2

static int exif_error_stub(const char *msg) { (void)msg; return 0; }

/* real code: exif_process_IFD_in_MAKERNOTE() (relevant fragment) */
static int exif_process_IFD_in_MAKERNOTE(maker_note_type *maker_note,
                                          size_t value_len, int offset_mode)
{
    size_t data_len; /* not given a default value */

    if(maker_note->offset >= value_len) {
        exif_error_stub("IFD data too short");
        return 0;
    }

    /* --- BEFORE (vulnerable) snippet begins --- */
    switch(offset_mode) {
        case MN_OFFSET_MAKER:
            data_len = value_len - maker_note->offset;
            break;
        default:
        case MN_OFFSET_NORMAL:
            /* BUG: data_len is never assigned on this (the common,
               default) path */
            break;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    /* uses data_len, uninitialized on the MN_OFFSET_NORMAL path, to
       decide how many bytes of the maker-note value may be scanned */
    if(data_len > value_len) {
        exif_error_stub("maker note data length exceeds value buffer");
        return 0;
    }

    return 1;
}

void simulate_exif_makernote_normal_offset(void)
{
    maker_note_type mn;
    mn.offset = 4;
    exif_process_IFD_in_MAKERNOTE(&mn, 32, MN_OFFSET_NORMAL);
}
