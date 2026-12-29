/*
 * Repo: radareorg/radare2
 * Commit: 9236f44a28812fe911814e1b3a7bcf1e4de5d3c2
 *   ("Fix #25650 - Command injection in curl PDB download")
 * CVE: none tracked yet (fixed 2026-03-26; reported via radare2 #25650)
 * Original file: libr/socket/socket_http.c
 * Original function: socket_http_get_recursive()
 * Bug: when built without SSL support, radare2 shells out to the system
 *   `curl` binary to fetch a URL (e.g. a PDB symbol-server URL derived
 *   from an untrusted binary's debug info, via `rabin2 -PP`). Each
 *   attacker-influenced string (URL, extra headers, temp file paths) is
 *   passed through r_str_escape_sh(), which escapes characters assuming
 *   the *escaped* result will be wrapped in DOUBLE quotes -- but the
 *   command line was built wrapping each escaped value in SINGLE quotes
 *   instead ("'%s'"). Because r_str_escape_sh() does not escape for a
 *   single-quote shell context, a value containing a single quote (or a
 *   backtick, which single quotes do not neutralize either given the
 *   mismatched escaping) can break out of the quoted argument and inject
 *   additional shell syntax into the string handed to r_sys_cmd()
 *   (-> popen()/system()-style shell execution). The fix simply switched
 *   the wrapping quotes from single to double, matching what
 *   r_str_escape_sh() actually escapes for.
 * Fragment note: r_str_escape_sh()/r_sys_cmd()/RStrBuf are stubbed down
 *   to the minimum needed to reproduce the quote-mismatch bug; the
 *   double-quote fix is intentionally NOT applied (that's the bug).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stand-in for r_str_escape_sh(): escapes backslash and double-quote
   characters (i.e. for use INSIDE a double-quoted shell argument), same
   as the real radare2 helper. It does NOT escape single quotes. */
static char *escape_sh(const char *s)
{
    size_t len = strlen(s);
    char *out = malloc(len * 2 + 1);
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\\' || s[i] == '"')
            out[j++] = '\\';
        out[j++] = s[i];
    }
    out[j] = '\0';
    return out;
}

/* Stand-in for r_sys_cmd(): runs a shell command line. */
static int r_sys_cmd(const char *command)
{
    return system(command);
}

/* Models socket_http_get_recursive()'s curl-invocation path. */
static char *build_curl_command(const char *url, const char *header_file,
                                 const char *body_file, unsigned redirections)
{
    char *escaped_url = escape_sh(url);
    char *escaped_header_file = escape_sh(header_file);
    char *escaped_body_file = escape_sh(body_file);

    char *command = malloc(4096);
    /* --- BEFORE (vulnerable) snippet begins --- */
    /* escape_sh() escapes for a DOUBLE-quoted context, but the values are
       wrapped in SINGLE quotes here -- a single quote (or backtick) in
       `url` is not neutralized by escape_sh() and breaks out of '%s'. */
    snprintf(command, 4096,
             "curl -s -D '%s' -o '%s' -L --max-redirs %u '%s'",
             escaped_header_file, escaped_body_file, redirections,
             escaped_url);
    /* --- BEFORE (vulnerable) snippet ends --- */

    free(escaped_url);
    free(escaped_header_file);
    free(escaped_body_file);
    return command;
}

int fetch_pdb_via_curl(const char *pdb_url)
{
    char *command = build_curl_command(pdb_url, "/tmp/r2_hdr",
                                        "/tmp/r2_body", 5);
    int rc = r_sys_cmd(command);
    free(command);
    return rc;
}

int main(void)
{
    /* Attacker-controlled PDB name/URL taken from a crafted binary's
       debug directory, reaching rabin2 -PP -> socket_http_get_recursive(). */
    return fetch_pdb_via_curl(
        "http://example.com/'; touch /tmp/r2_pwned; echo '");
}
