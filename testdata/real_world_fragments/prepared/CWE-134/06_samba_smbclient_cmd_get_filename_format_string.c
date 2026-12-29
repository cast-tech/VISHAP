/*
 * Repo: Samba (source/client/client.c, smbclient)
 * Patch: samba-3.2.12-CVE-2009-1886.patch, commit
 *   9ae0b136599d121488a09d216b30d56280d7bc7e ("Fix bug 6478")
 * CVE: CVE-2009-1886
 * Original file: source/client/client.c
 * Original function: cmd_get() (and, identically, cmd_dir(), cmd_du(),
 *   cmd_more(), cmd_mget(), cmd_mkdir(), and others in the same file)
 * Bug: smbclient's interactive `get <filename>` command (and several
 *   sibling commands) built the remote path to fetch with:
 *
 *       rname = talloc_asprintf_append(rname, fname);
 *
 *   `talloc_asprintf_append()` is a printf-family function whose second
 *   parameter is a FORMAT STRING, but `fname` -- the filename typed by
 *   the interactive user, or read back from a directory listing served
 *   by the (potentially malicious/compromised) remote SMB server -- was
 *   passed directly as that format string instead of as a `"%s"` data
 *   argument. A filename containing printf conversion specifiers
 *   (`%s`, `%n`, ...) is interpreted as format directives, letting a
 *   malicious server (or a locally malicious filename) crash the
 *   client or, via `%n`, write to arbitrary memory. Fixed across all
 *   affected call sites by passing a literal `"%s"` format string with
 *   the untrusted value as its argument:
 *   `talloc_asprintf_append(rname, "%s", fname)`.
 * Fragment note: `talloc_asprintf_append()` stubbed to the minimum
 *   needed to reproduce the format-string misuse (it forwards to
 *   vsnprintf() exactly as the real talloc helper does internally).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stand-in for talloc_asprintf_append(): appends the vsnprintf()-
   formatted result of `fmt` (and its varargs) onto the existing
   string `s`, exactly as the real talloc helper does. */
static char *talloc_asprintf_append(char *s, const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    size_t old_len = s ? strlen(s) : 0;
    char *out = realloc(s, old_len + strlen(buf) + 1);
    if (!out)
        return NULL;
    memcpy(out + old_len, buf, strlen(buf) + 1);
    return out;
}

/*
 * Models cmd_get()'s remote-path construction from the user/
 * server-supplied filename.
 */
static char *build_remote_path(const char *cur_dir, const char *fname)
{
    char *rname = strdup(cur_dir);

    /* --- BEFORE (vulnerable) snippet begins --- */
    rname = talloc_asprintf_append(rname, fname); /* fname used as the
                                                       FORMAT STRING,
                                                       not as data */
    /* --- BEFORE (vulnerable) snippet ends --- */

    return rname;
}

int main(void)
{
    /* A filename served by a malicious/compromised SMB server (or
       typed by a local user into `get <filename>`) containing printf
       conversion specifiers. */
    const char *malicious_fname = "report%s%s%s%s%n.txt";

    char *rname = build_remote_path("\\current\\dir\\", malicious_fname);
    printf("remote path: %s\n", rname ? rname : "(null)");
    free(rname);
    return 0;
}
