/*
 * Repo: FFmpeg
 * Commit: badc6d4d0b35a382b3c630e1d355de5cb688b1ae
 * CVE: none
 * Original file: libavcodec/mpegvideo.c
 * Original function: MPV_motion_lowres()
 *
 * Bug: Field-picture motion compensation selected ref_picture based on
 * field_select/picture_structure flags without verifying the resulting
 * ref_picture[0] pointer was actually set, leading to a NULL dereference
 * when decoding malformed field-coded streams (ref_picture[0] used inside
 * mpeg_motion_lowres()).
 */

typedef struct AVFrame AVFrame;
struct AVFrame {
    unsigned char **data;
};

typedef struct Picture Picture;
struct Picture {
    AVFrame *f;
};

typedef struct MpegEncContext MpegEncContext;
struct MpegEncContext {
    int picture_structure;
    int field_select[2][2];
    int pict_type;
    int first_field;
    Picture *current_picture_ptr;
};

static void mpeg_motion_lowres(MpegEncContext *s, unsigned char *dest_y,
                                unsigned char *dest_cb, unsigned char *dest_cr,
                                int a, int b, int field_sel,
                                unsigned char **ref_picture);

static void MPV_motion_lowres(MpegEncContext *s, unsigned char *dest_y,
                               unsigned char *dest_cb, unsigned char *dest_cr,
                               int dir, unsigned char **ref_picture)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (s->picture_structure != s->field_select[dir][0] + 1 &&
        s->pict_type != 2 /* AV_PICTURE_TYPE_B */ && !s->first_field) {
        ref_picture = s->current_picture_ptr->f->data;

    }
    mpeg_motion_lowres(s, dest_y, dest_cb, dest_cr,
                       0, 0, s->field_select[dir][0],
                       ref_picture);
    /* --- BEFORE (vulnerable) snippet ends --- */
}
