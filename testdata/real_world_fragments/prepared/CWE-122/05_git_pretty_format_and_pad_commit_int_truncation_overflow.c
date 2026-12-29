/*
 * Repo: git/git
 * Commit: 81dc898df9b4b4035534a927f3234a3839b698bf
 *   ("pretty: fix out-of-bounds write caused by integer overflow")
 * CVE: CVE-2022-41903
 * Original file: pretty.c
 * Original function: format_and_pad_commit()
 * Bug: when `git log`/`git archive` (via the `export-subst`
 *   gitattribute) formats a commit with a padding placeholder
 *   (e.g. `%>(N)`), format_and_pad_commit() ends by growing the
 *   destination strbuf `sb` and copying the padded text into it:
 *
 *       int sb_len = sb->len, offset = 0;
 *       ...
 *       strbuf_addchars(sb, ' ', padding);
 *       memcpy(sb->buf + sb_len + offset, local_sb.buf, local_sb.len);
 *
 *   `sb->len` is a `size_t` that can legitimately exceed INT_MAX when
 *   formatting a sufficiently large commit message/history (over 2GB),
 *   but it is captured into `int sb_len`, truncating/wrapping it. The
 *   subsequent memcpy() then computes its destination as
 *   `sb->buf + (wrapped, wrong sb_len) + offset` instead of
 *   `sb->buf + (true, huge sb->len) + offset` -- landing outside the
 *   region that was actually grown for this write, and writing
 *   `local_sb.len` bytes there: a heap-based buffer overflow. The fix
 *   changed `sb_len`/`offset`/`total_consumed` from `int` to `size_t`
 *   throughout the function.
 * Fragment note: local_sb/sb modeled as minimal growable buffers; the
 *   attacker-controlled input is a commit message long enough to push
 *   sb->len past INT_MAX before the padding write, matching the real
 *   reproducer (`git log -1 --pretty=... <huge commit>`).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *buf;
    size_t len;
    size_t alloc;
} strbuf;

static void strbuf_init(strbuf *sb, size_t hint)
{
    sb->alloc = hint ? hint : 16;
    sb->buf = malloc(sb->alloc);
    sb->len = 0;
}

static void strbuf_grow(strbuf *sb, size_t extra)
{
    if (sb->len + extra > sb->alloc) {
        sb->alloc = sb->len + extra;
        sb->buf = realloc(sb->buf, sb->alloc);
    }
}

/* Models strbuf_addchars(sb, ' ', padding): grows sb by `padding` bytes
   of fill and advances sb->len -- exactly matches the real allocation
   step that (correctly) sizes the buffer for the whole huge length. */
static void strbuf_addchars(strbuf *sb, char c, size_t padding)
{
    strbuf_grow(sb, padding);
    memset(sb->buf + sb->len, c, padding);
    sb->len += padding;
}

/*
 * Models the tail of format_and_pad_commit()'s non-truncating branch.
 */
static void format_and_pad_write(strbuf *sb, const strbuf *local_sb,
                                  int padding, int len)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    int sb_len = (int) sb->len, offset = 0; /* truncates a huge size_t
                                                sb->len down to int */

    padding = padding - len + (int) local_sb->len;
    strbuf_addchars(sb, ' ', (size_t) padding); /* correctly grows sb
                                                    using the TRUE (huge)
                                                    sb->len internally */
    memcpy(sb->buf + sb_len + offset, local_sb->buf, local_sb->len);
    /* destination computed from the WRONG (truncated) sb_len: lands
       far from where sb was actually just grown to accommodate this
       write -- heap buffer overflow */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    strbuf sb;
    strbuf_init(&sb, 64);

    /* Simulate sb->len already exceeding INT_MAX, as happens when
       formatting a multi-gigabyte commit message before reaching the
       padding placeholder (the real reproducer commits >2GB of
       message text, then applies a `%>(N)` padding operator). */
    sb.len = (size_t) INT32_MAX + 16; /* > INT_MAX: truncates when
                                          stored into `int sb_len` */
    sb.alloc = sb.len + 64;
    sb.buf = realloc(sb.buf, sb.alloc);

    strbuf local_sb;
    strbuf_init(&local_sb, 8);
    strbuf_addchars(&local_sb, 'A', 4); /* the short padded text itself */

    format_and_pad_write(&sb, &local_sb, /*padding=*/8, /*len=*/4);

    printf("done\n");
    free(sb.buf);
    free(local_sb.buf);
    return 0;
}
