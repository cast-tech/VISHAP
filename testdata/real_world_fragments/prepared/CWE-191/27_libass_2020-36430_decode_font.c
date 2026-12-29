/*
 * Repo: libass/libass
 * Commit: 017137471d0043e0321e377ed8da48e45a3ec632
 * CVE: CVE-2020-36430
 * NVD CWE: CWE-191
 * Original file: ass.c
 * Original function: decode_font
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Relabeled (2026-10-10): originally mined into CWE-369 (divide by zero) - the body's
 * `size / 4` divisions (divisor is the constant 4, never zero) satisfied the promotion
 * script's loose "a division exists somewhere in the body" check, but there is no
 * divide-by-zero risk anywhere in this fragment. NVD's own description is "wrong integer
 * data type is used for subtraction": `size % 4 - 1` underflows when `size % 4 == 0`
 * because `size`/`dsize` are `size_t` (unsigned) - a genuine integer underflow feeding a
 * malloc() size calculation, not a division bug. Moved to CWE-191; not re-verified against
 * a different CWE-shape check beyond the relabel itself.
 * Bug (NVD): libass 0.15.x before 0.15.1 has a heap-based buffer overflow in decode_chars (called from decode_font and process_text) because the wrong integer data type is used for subtraction.
 * Fix (changed lines, for reference):
 *   -     buf = malloc(size / 4 * 3 + FFMAX(size % 4 - 1, 0));
 *   +     buf = malloc(size / 4 * 3 + FFMAX(size % 4, 1) - 1);
 *   -     assert(dsize == size / 4 * 3 + FFMAX(size % 4 - 1, 0));
 *   +     assert(dsize == size / 4 * 3 + FFMAX(size % 4, 1) - 1);
 */
static int decode_font(ASS_Track *track)
{
    unsigned char *p;
    unsigned char *q;
    size_t i;
    size_t size;                   // original size
    size_t dsize;                  // decoded size
    unsigned char *buf = 0;

    ass_msg(track->library, MSGL_V, "Font: %d bytes encoded data",
            track->parser_priv->fontdata_used);
    size = track->parser_priv->fontdata_used;
    if (size % 4 == 1) {
        ass_msg(track->library, MSGL_ERR, "Bad encoded data size");
        goto error_decode_font;
    }
    buf = malloc(size / 4 * 3 + FFMAX(size % 4 - 1, 0));
    if (!buf)
        goto error_decode_font;
    q = buf;
    for (i = 0, p = (unsigned char *) track->parser_priv->fontdata;
         i < size / 4; i++, p += 4) {
        q = decode_chars(p, q, 4);
    }
    if (size % 4 == 2) {
        q = decode_chars(p, q, 2);
    } else if (size % 4 == 3) {
        q = decode_chars(p, q, 3);
    }
    dsize = q - buf;
    assert(dsize == size / 4 * 3 + FFMAX(size % 4 - 1, 0));

    if (track->library->extract_fonts) {
        ass_add_font(track->library, track->parser_priv->fontname,
                     (char *) buf, dsize);
    }

error_decode_font:
    free(buf);
    reset_embedded_font_parsing(track->parser_priv);
    return 0;
}
