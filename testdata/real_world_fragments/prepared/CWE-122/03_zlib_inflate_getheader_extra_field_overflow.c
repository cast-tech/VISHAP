/*
 * Repo: madler/zlib
 * Commit: eff308af425b67093bab25f80f1ae950166bece1
 *   ("Fix a bug when getting a gzip header extra field with inflate().")
 * CVE: CVE-2022-37434
 * Original file: inflate.c
 * Original function: inflate() (EXTRA state handling)
 * Bug: when a caller has registered a gzip header callback via
 *   inflateGetHeader() with a fixed-size `extra` buffer
 *   (`head->extra`, capacity `head->extra_max`), inflate() copies
 *   incoming "extra field" bytes into that buffer as they arrive,
 *   potentially across several inflate() calls. The copy destination
 *   offset `len = head->extra_len - state->length` was computed and
 *   used unconditionally whenever `head != Z_NULL && head->extra !=
 *   Z_NULL`, with NO check that `len` was still within
 *   `head->extra_max`. When the gzip header's extra field is larger
 *   than the caller's buffer and delivered across multiple inflate()
 *   calls, `len` can grow past `extra_max`, so `head->extra + len`
 *   points past the end of the caller-supplied buffer -- and the
 *   subsequent zmemcpy() still executes, overflowing it. Fixed by
 *   adding `len < state->head->extra_max` to the guard before doing
 *   the copy at all.
 * Fragment note: state machine reduced to the two fields that matter
 *   (`length` = bytes of extra field still to come this call,
 *   `extra_len` = total extra-field length already seen) and a single
 *   copy step, matching inflate()'s real EXTRA-state loop body.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char *extra;      /* caller-supplied fixed-size buffer */
    unsigned extra_max;        /* its capacity */
} gz_header;

typedef struct {
    gz_header *head;
    unsigned length;           /* extra-field bytes remaining to copy */
    unsigned extra_len;        /* total extra-field length seen so far */
} inflate_state;

/*
 * Models one inflate() call's handling of the EXTRA state: `next` is the
 * next `have` bytes of compressed-stream input (here: attacker-supplied
 * gzip header extra-field bytes).
 */
static void inflate_extra_step(inflate_state *state, const unsigned char *next,
                                unsigned have)
{
    unsigned copy = state->length;
    if (copy > have) copy = have;

    if (copy) {
        /* --- BEFORE (vulnerable) snippet begins --- */
        if (state->head != NULL && state->head->extra != NULL) {
            unsigned len = state->extra_len - state->length;
            /* no check that `len < state->head->extra_max` before using
               it as a write offset into the fixed-size caller buffer */
            memcpy(state->head->extra + len, next,
                   len + copy > state->head->extra_max
                       ? state->head->extra_max - len   /* underflows/huge
                                                            if len > extra_max */
                       : copy);
        }
        /* --- BEFORE (vulnerable) snippet ends --- */
        state->length -= copy;
    }
}

int main(void)
{
    /* Caller registered a small fixed extra-field buffer via
       inflateGetHeader(), e.g. extra_max == 16. */
    unsigned char extra_buf[16];
    gz_header head = { extra_buf, sizeof(extra_buf) };

    /* Attacker's gzip header advertises a much larger extra field
       (extra_len) than the caller's buffer, delivered in two chunks
       across two inflate() calls so that on the second call `len`
       (== extra_len - length) already exceeds extra_max. */
    inflate_state state = { &head, /*length=*/40, /*extra_len=*/64 };

    unsigned char chunk1[24] = {0};
    inflate_extra_step(&state, chunk1, sizeof(chunk1)); /* consumes 24,
                                                             length -> 16 */

    /* Second call: len = extra_len - length = 64 - 16 = 48, already past
       extra_max (16) -- the vulnerable memcpy still runs and writes
       past the end of extra_buf. */
    unsigned char chunk2[16] = {0x41, 0x41, 0x41, 0x41};
    inflate_extra_step(&state, chunk2, sizeof(chunk2));

    printf("done, remaining length=%u\n", state.length);
    return 0;
}
