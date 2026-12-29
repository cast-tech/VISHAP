/*
 * Repo: libcgroup/libcgroup
 * Commit: ba76ddb8345d8d52ea2a992a4ac6543ef32ecefd ("config: pass NULL
 * when probing systemd default cgroup")
 * CVE: none (upstream issue #526)
 * Original file: src/api.c (bug site: cg_concat_path()); src/config.c
 * (systemd_default_cgroup_exists(), the caller that triggered it)
 *
 * Bug: cg_concat_path() decides whether a trailing slash is already
 * present before joining a prefix and suffix into a cgroup path:
 *
 *     static char *cg_concat_path(const char *pref, const char *suf, char *path)
 *     {
 *         if ((suf[strlen(suf)-1] == '/') ||
 *             ((strlen(suf) == 0) && (pref[strlen(pref)-1] == '/')))
 *             ...
 *
 * `strlen(suf)` returns a `size_t` (unsigned). The LEFT operand of the
 * `||`, `suf[strlen(suf)-1]`, is evaluated UNCONDITIONALLY -- C does
 * not short-circuit based on the right operand's `strlen(suf) == 0`
 * check, since that check is a separate, later sub-expression, not a
 * guard in front of this one. When the caller passes an EMPTY string
 * for `suf` (e.g. `cg_build_path("", path, NULL)`,
 * systemd_default_cgroup_exists()'s probe for the cgroup v2 root),
 * `strlen(suf) == 0`, so `strlen(suf) - 1` underflows to `SIZE_MAX`.
 * Because pointer arithmetic wraps modulo the address space exactly
 * like the unsigned subtraction did, `suf[SIZE_MAX]` == `suf + SIZE_MAX`
 * lands EXACTLY on `suf[-1]` -- one byte BEFORE the start of the
 * (possibly zero-length, string-literal) buffer `suf` points to. This
 * is a classic CWE-127 buffer under-read: an `arr[strlen(arr) - 1]`
 * idiom that silently reads before the buffer whenever `arr` is empty,
 * because the emptiness check that was meant to guard it is actually
 * on the OTHER side of the `||` and never short-circuits this
 * evaluation. The fix (in the caller) avoids ever passing an empty
 * string as `suf`, passing `NULL` instead so `cg_build_path()` skips
 * the suffix concatenation entirely.
 *
 * Verification: compiled with clang and run under
 * -fsanitize=address,undefined (gcc's ASan does not redzone
 * mergeable string-literal sections the same way and does not
 * reliably catch this one); ASan reports "global-buffer-overflow ...
 * READ of size 1 ... located 1 bytes before global variable '.str.1'
 * ... ascii string ''" at the `suf[strlen(suf)-1] == '/'` line below,
 * matching the upstream report ("sits one byte to the left of the
 * empty string literal").
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define FILENAME_MAX_ 4096

/* --- BEFORE (vulnerable) snippet begins: src/api.c, cg_concat_path() --- */
static char *cg_concat_path(const char *pref, const char *suf, char *path)
{
    /* CWE-127: suf[strlen(suf)-1] is evaluated regardless of whether
     * suf is empty -- the `strlen(suf) == 0` check on the right side
     * of the `||` does NOT guard this left operand. */
    if ((suf[strlen(suf) - 1] == '/') ||
        ((strlen(suf) == 0) && (pref[strlen(pref) - 1] == '/')))
        snprintf(path, FILENAME_MAX_, "%s%s", pref, suf + ((suf[0] == '/') ? 1 : 0));
    else
        snprintf(path, FILENAME_MAX_, "%s%s/", pref, suf + ((suf[0] == '/') ? 1 : 0));

    path[FILENAME_MAX_ - 1] = '\0';

    return path;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char path[FILENAME_MAX_];

    /* Mirrors systemd_default_cgroup_exists()'s probe for the cgroup
     * v2 root: cg_build_path("", path, NULL), which forwards an empty
     * string literal as `suf`. */
    cg_concat_path("/sys/fs/cgroup", "", path);

    printf("path=%s\n", path);
    return 0;
}
