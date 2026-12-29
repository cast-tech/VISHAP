/*
 * Repo: strongswan/strongswan
 * Commit: 8ae96ed798c582f6ed2973ceae06725a1978d4c5 ("sec-updater: Use
 * process_t to avoid potential command injection")
 * CVE: none
 * Original file: src/sec-updater/sec-updater.c
 * Original functions: update_database() (the bug), main() (the source
 * of the tainted `version` string, parsed field-by-field out of a
 * downloaded Debian "Packages" index file)
 *
 * Bug: main() parses a Debian-style "Packages" file line by line with
 * a plain strstr("Version: ")+strndup() scan -- taking the "Version:"
 * field's value verbatim, up to the next newline, with no character
 * validation -- and passes it to update_database() as `version`.
 * update_database() then builds a shell command with snprintf(),
 * embedding both that `version` and a `release` string (read back out
 * of the local package database) unescaped, and hands the result to
 * system():
 *     snprintf(command, BUF_LEN, "dpkg --compare-versions %s lt %s",
 *              release, version);
 *     if (system(command) == 0) { ... }
 * The Packages file is fetched from a remote URI (sec-updater's
 * `--uri` option) or read from a local `--file` path; per the upstream
 * commit message, "the version passed to the dpkg command comes from a
 * local Packages file... but if the script is called on a random file
 * or the attacker can control its contents, it might be possible to
 * inject commands." Any repository/mirror able to serve a crafted
 * Packages file with a "Version:" field containing shell metacharacters
 * (`;`, backticks, `$(...)`) can therefore run arbitrary commands as
 * the sec-updater process. Fixed by replacing the snprintf()+system()
 * shell invocation with a fork/execve-based process_t helper
 * (`dpkg --compare-versions <release> lt <version>` passed as separate
 * argv[] elements, never re-parsed by a shell).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF_LEN 1024

/* --- BEFORE (vulnerable) snippet begins --- */
static int update_database(const char *release, const char *version)
{
    char command[BUF_LEN];

    /* CWE-78: `release` (from the local version database) and
     * `version` (parsed straight out of an externally-supplied
     * Packages file, see parse_version_field() below) are embedded
     * unescaped into a shell command line. */
    snprintf(command, BUF_LEN, "dpkg --compare-versions %s lt %s",
             release, version);

    return system(command);
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* Models main()'s line-oriented parsing of a downloaded Packages file:
 * `version = strndup(pos, newline - pos);` with no validation. */
static char *parse_version_field(const char *line)
{
    const char *prefix = "Version: ";
    size_t plen = strlen(prefix);
    if (strncmp(line, prefix, plen) != 0) {
        return NULL;
    }
    const char *start = line + plen;
    const char *end = strchr(start, '\n');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    char *out = malloc(len + 1);
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

int main(void)
{
    /* A crafted "Packages" index file entry, as could be served by a
     * malicious or compromised apt mirror. */
    const char *malicious_line =
        "Version: 1.0; touch /tmp/pwned;\n";

    char *version = parse_version_field(malicious_line);
    if (version) {
        update_database("0.9", version);
        free(version);
    }
    return 0;
}
