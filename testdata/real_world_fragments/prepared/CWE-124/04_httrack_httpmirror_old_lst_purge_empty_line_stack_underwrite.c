/*
 * Repo: xroche/httrack
 * Commit: 3a096c589a07da3a398a6bf447868acff34acb05 ("x[strlen(x) - 1]
 * indexes before the buffer on an empty string (#780)")
 * CVE: none (confirmed under ASan/UBSan by the project's own test
 * suite; GitHub issues #768, #770, #780)
 * Original file: src/htscore.c
 * Original function: httpmirror() -- the "old.lst minus new.lst"
 * --purge-old / --changes bookkeeping loop
 *
 * Bug: after a mirror run, httpmirror() walks every line of
 * hts-cache/old.lst (the previous run's file index, one filenote()
 * entry per line formatted as "[<relative-path>]") to find files the
 * new run no longer references. For each line it builds the absolute
 * path with `strcpybuff(file, path_html); strcatbuff(file, line + 1);`
 * (skipping the leading '[') and then strips the trailing ']' in
 * place with `file[strlen(file) - 1] = '\0';`. The real linput()
 * helper reads old.lst in fixed 999-byte chunks with no lookahead, so
 * a source line that is exactly 1000 bytes long comes back as two
 * separate "lines": a 999-byte chunk, and then a second, one-byte
 * line holding only the original line's trailing ']'. When that
 * one-byte remainder is processed, `line + 1` is the empty string,
 * and when the mirror was built without -O/-N (path_html itself also
 * empty), `file` ends up as the empty string too. `strlen(file)` is
 * then 0, so `file[strlen(file) - 1]` becomes `file[(size_t)-1]`,
 * which -- because pointer-plus-SIZE_MAX wraps modulo the address
 * space -- writes the NUL one byte before the start of the stack
 * array `file[HTS_URLMAXSIZE * 2]`: a one-byte stack out-of-bounds
 * write, confirmed by the project under ASan/UBSan and reachable by
 * crawling an attacker-controlled site whose page triggers a
 * save-path of the right length, then re-crawling the same project
 * with --purge-old. Fixed by replacing the raw `strlen(x) - 1`
 * indexing idiom everywhere with a `hts_striplastchar()` /
 * `hts_choplastchar()` helper family that checks for an empty string
 * before touching the last byte.
 */
#include <stdio.h>
#include <string.h>

#define HTS_URLMAXSIZE 2048
#define BIGSTK /* stand-in for the real BIGSTK stack-placement annotation */

#define strnotempty(s) ((s)[0] != '\0')

static void strcpybuff(char *dst, const char *src) { strcpy(dst, src); }
static void strcatbuff(char *dst, const char *src) { strcat(dst, src); }

/* Minimal stand-in for linput(): the real helper reads (up to) a fixed
 * number of bytes of the next line from `f` into `line`, NUL
 * terminated, with no lookahead for more data on the line. Reading
 * old.lst in 999-byte chunks means a genuine 1000-byte filenote()
 * entry "[<999-byte-path>]" comes back as a 999-byte chunk followed by
 * a second, one-byte "line" holding just the closing ']'. This stub
 * models that one-byte leftover case directly. */
static void linput(FILE *f, char *line, size_t max)
{
    (void)f;
    (void)max;
    strcpy(line, "]"); /* the truncated one-byte remainder of a long line */
}

/* Simplified stand-in for one iteration of httpmirror()'s "old.lst
 * minus new.lst" purge loop body. */
static void process_old_lst_entry(FILE *old_lst, const char *path_html)
{
    char line[1100];

    /* --- BEFORE (vulnerable) snippet begins --- */
    char BIGSTK file[HTS_URLMAXSIZE * 2];

    linput(old_lst, line, 1000);
    if (!strnotempty(line))
        return;
    strcpybuff(file, path_html);
    strcatbuff(file, line + 1);
    file[strlen(file) - 1] = '\0'; /* strlen(file) == 0 here: writes
                                     * file[(size_t)-1], one byte before
                                     * the start of file[] -- CWE-124 */
    printf("purge candidate: %s\n", file);
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    FILE *old_lst = fopen("/dev/null", "rb");
    if (!old_lst)
        return 1;

    /* path_html == "": the default mirror layout, built without an
     * -O/-N output-path prefix configured. */
    process_old_lst_entry(old_lst, "");

    fclose(old_lst);
    return 0;
}
