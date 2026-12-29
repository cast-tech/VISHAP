/*
 * Repo: wazuh/wazuh
 * Commit: 1db7e969c50f42f0682d5e3c30c866e0a5c06d0b (PR #34658, "Fix
 * Heap-based NULL WRITE Buffer Underflows")
 * CVE: none (internal security fix, PR references issue "bug/4093")
 * Original file: src/shared/remoted_op.c
 * Original function: parse_uname_string()
 *
 * Bug: parse_uname_string() parses an agent-supplied `uname` string
 * of the form `"<name> [<name>: <version> (<codename>)]"`. For the
 * Linux/non-Windows branch, once the OS name is extracted up to the
 * literal " [" delimiter:
 *
 *     str_tmp = strstr(uname, " [");
 *     *str_tmp = '\0';
 *     str_tmp += 2;
 *     os_strdup(str_tmp, osd->os_name);
 *     if (str_tmp = strstr(osd->os_name, ": "), str_tmp) {
 *         ...
 *     } else {
 *         *(osd->os_name + strlen(osd->os_name) - 1) = '\0';
 *     }
 *
 * the `else` branch assumes `osd->os_name` is non-empty and trims its
 * trailing character by writing `'\0'` at
 * `osd->os_name + strlen(osd->os_name) - 1`. If the agent sends a
 * `uname` ending exactly at " [" (nothing after the bracket, e.g.
 * `"Linux x86_64 ["`), `osd->os_name` becomes the EMPTY string.
 * `strlen(osd->os_name)` is then `0`, a `size_t`, so
 * `strlen(osd->os_name) - 1` wraps around to `SIZE_MAX`; adding that
 * to the pointer is equivalent (mod 2^64) to `osd->os_name - 1` --
 * writing `'\0'` ONE BYTE BEFORE the (1-byte, `strdup("")`-sized)
 * heap allocation. This is entirely attacker-controlled: `uname` is
 * supplied by a remote agent over the wire. Three sibling call sites
 * in the same function (`os_version`, `os_codename`, and the Windows
 * branch's `str_tmp`) had the identical unchecked
 * `strlen(x) - 1` pattern and got the same class of fix -- guard with
 * `len > 0` before touching `x[len - 1]`.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "heap-buffer-overflow ... WRITE of size 1 ... located
 * 1 bytes before" the `os_name` heap region at the
 * `*(osd->os_name + strlen(osd->os_name) - 1) = '\0';` line below,
 * for `uname == "Linux x86_64 ["` -- matching the upstream PR's own
 * "empty os_name" regression test case exactly.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *os_name;
    char *os_version;
} os_data;

static char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    memcpy(p, s, n);
    return p;
}

/* --- BEFORE (vulnerable) snippet begins: src/shared/remoted_op.c,
 * parse_uname_string() (simplified to the os_name-trimming branch
 * that reproduces the bug) --- */
static void
parse_uname_string(char *uname, os_data *osd)
{
    char *str_tmp;

    if (str_tmp = strstr(uname, " ["), str_tmp) {
        *str_tmp = '\0';
        str_tmp += 2;
        osd->os_name = xstrdup(str_tmp); /* can be "" if uname ended at " [" */

        if (str_tmp = strstr(osd->os_name, ": "), str_tmp) {
            *str_tmp = '\0';
            str_tmp += 2;
            osd->os_version = xstrdup(str_tmp);
        } else {
            /* CWE-124: strlen(osd->os_name) can be 0 (empty string,
             * remotely controlled via `uname`), and
             * strlen(...) - 1 then wraps to SIZE_MAX, making this
             * write land one byte BEFORE osd->os_name's allocation. */
            *(osd->os_name + strlen(osd->os_name) - 1) = '\0';
        }
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A remote agent's uname string ending exactly at " [", with no
     * OS name following the bracket -- exactly the upstream PR's
     * "empty os_name" regression test input. */
    char uname[] = "Linux x86_64 [";

    os_data osd;
    osd.os_name = NULL;
    osd.os_version = NULL;

    parse_uname_string(uname, &osd);

    printf("os_name=\"%s\"\n", osd.os_name ? osd.os_name : "(null)");

    free(osd.os_name);
    free(osd.os_version);
    return 0;
}
