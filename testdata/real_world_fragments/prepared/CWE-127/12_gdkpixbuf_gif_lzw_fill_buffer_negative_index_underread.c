/*
 * Repo: GNOME/gdk-pixbuf
 * Commit: 23e2a7c4b7794220ecd77389b3976c0767fc839d ("gif: Prevent
 * access to negative array indexes")
 * CVE: none (GNOME Bugzilla #778584)
 * Original file: gdk-pixbuf/io-gif.c
 * Original function: gif_lzw_fill_buffer()
 *
 * Bug: gif_lzw_fill_buffer() refills the GIF LZW decompressor's block
 * buffer. To preserve the last two bytes of the previous block for
 * the LZW bit-reader, it starts by copying them forward:
 *
 *     context->block_buf[0] = context->block_buf[context->code_last_byte - 2];
 *     context->block_buf[1] = context->block_buf[context->code_last_byte - 1];
 *
 * `code_last_byte` is initialized to 0 when the GIF LZW decoder is set
 * up, and is only updated to `2 + context->block_count` AFTER a
 * successful fill. A pathological/corrupt GIF stream can reach
 * gif_lzw_fill_buffer() (with `code_done` still false) before any
 * prior fill has happened -- i.e. with `code_last_byte` still 0 -- so
 * `context->code_last_byte - 2` and `- 1` evaluate to -2 and -1.
 * `block_buf` is a fixed `guchar block_buf[280]` array, so indexing it
 * with a negative value reads two bytes BEFORE the start of the
 * array: a classic CWE-127 out-of-bounds read caused by an
 * unvalidated index computation. UBSan flagged this directly:
 * "io-gif.c:509:44: runtime error: index -2 out of bounds for type
 * 'guchar [280]'" (and the following line for -1). The fix adds a
 * guard, `if (context->code_last_byte < 2) { ...error...; return -2; }`,
 * before these two lines.
 *
 * Verification: compiled and run under
 * -fsanitize=undefined,bounds -fno-sanitize-recover=undefined,bounds;
 * it aborts with "index -2 out of bounds for type 'unsigned char
 * [280]'" at the first of the two copy lines below, reproducing the
 * upstream UBSan report verbatim.
 */
#include <stdio.h>
#include <string.h>

typedef unsigned char guchar;

typedef struct {
    guchar block_buf[280];
    int code_last_byte;
    int code_done;
    int block_count;
} GifContext;

static int
get_data_block(GifContext *context, guchar *buf)
{
    /* Simplified stand-in for the real block reader: simulate a short
     * 5-byte data block being read into `buf`. The negative-index bug
     * below occurs before this is even reached in a meaningful way. */
    context->block_count = 5;
    memset(buf, 0x41, (size_t)context->block_count);
    return context->block_count;
}

/* --- BEFORE (vulnerable) snippet begins: gdk-pixbuf/io-gif.c --- */
static int
gif_lzw_fill_buffer(GifContext *context)
{
    int retval;

    if (context->code_done) {
        return -2;
    }

    /* CWE-127: on the very first fill, `code_last_byte` is still its
     * initial value of 0, so these read block_buf[-2] and
     * block_buf[-1] -- before the start of the array. */
    context->block_buf[0] = context->block_buf[context->code_last_byte - 2];
    context->block_buf[1] = context->block_buf[context->code_last_byte - 1];

    retval = get_data_block(context, &context->block_buf[2]);

    if (retval == -1) {
        return -1;
    }

    if (context->block_count == 0) {
        context->code_done = 1;
    }

    context->code_last_byte = 2 + context->block_count;

    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    GifContext ctx;

    memset(&ctx, 0, sizeof(ctx));
    /* As set up when the GIF LZW decoder state is initialized, before
     * any block has actually been filled. A pathological stream can
     * drive gif_lzw_fill_buffer() to run in exactly this state. */
    ctx.code_last_byte = 0;
    ctx.code_done = 0;

    gif_lzw_fill_buffer(&ctx);

    printf("code_last_byte now %d\n", ctx.code_last_byte);
    return 0;
}
