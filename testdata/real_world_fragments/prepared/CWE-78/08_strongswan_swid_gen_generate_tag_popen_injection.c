/*
 * Repo: strongswan/strongswan
 * Commit: 9ac3db8e63a59bdd6e4055f2f0498760985b5f42 ("swid-gen: Use
 * process_t to avoid potential command injection")
 * CVE: none
 * Original file: src/libimcv/swid_gen/swid_gen.c
 * Original function: generate_tag() (METHOD(swid_gen_t, generate_tag, ...))
 *
 * Bug: generate_tag() composes a shell command line with snprintf(),
 * embedding `sw_id` (and, on another branch, `package`/`version`)
 * verbatim -- with no shell quoting or escaping -- into a command
 * string that is then handed to popen(), which runs it through
 * `/bin/sh -c`:
 *     snprintf(command, BUF_LEN, "%s swid --entity-name \"%s\" "
 *              "--regid %s --software-id %s%s%s",
 *              this->generator, this->entity, this->regid, sw_id, ...);
 *     file = popen(command, "r");
 * Per the upstream commit message: "In a targeted request, the
 * software ID is provided by the IMV. If no database is used (which is
 * not the recommended setup), the ID is not validated and could
 * potentially contain special characters. With the previous command
 * string construction and use of popen(), which runs a shell, that
 * could potentially allow running arbitrary commands." Since `sw_id`
 * comes from a remote TNC/IMC-IMV protocol exchange, an attacker able
 * to influence it (e.g. a compromised or malicious client reporting
 * its own "software ID") can embed shell metacharacters -- backticks,
 * `;`, `$(...)` -- to run arbitrary commands as the process hosting
 * the IMV plugin. Fixed by replacing the snprintf()+popen() shell
 * invocation with an argv[] array passed to a fork/execve-based
 * process_t helper, so `sw_id` is passed as inert argv data and never
 * re-parsed as shell syntax.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF_LEN 1024
#define SWID_GENERATOR "/usr/local/bin/swid_generator"

typedef struct {
    char *generator;
    char *entity;
    char *regid;
} private_swid_gen_t;

/* --- BEFORE (vulnerable) snippet begins --- */
static char *generate_tag(private_swid_gen_t *this, char *sw_id,
                           char *package, char *version, int full,
                           int pretty)
{
    char tag_buf[8192];
    char command[BUF_LEN];
    FILE *file;
    char *tag = NULL;

    /* Compose the SWID generator command */
    if (full || !package || !version) {
        snprintf(command, BUF_LEN, "%s swid --entity-name \"%s\" "
                 "--regid %s --software-id %s%s%s",
                 this->generator, this->entity, this->regid, sw_id,
                 full ? " --full" : "", pretty ? " --pretty" : "");
    } else {
        snprintf(command, BUF_LEN, "%s swid --entity-name \"%s\" "
                 "--regid %s --name %s --version-string %s%s",
                 this->generator, this->entity, this->regid, package,
                 version, pretty ? " --pretty" : "");
    }

    /* Open a pipe stream for reading the SWID generator output --
     * CWE-78: `command` embeds attacker-influenced `sw_id` (from a
     * remote IMV request) with no shell quoting, and popen() runs it
     * via /bin/sh -c. */
    file = popen(command, "r");
    if (file) {
        size_t n = fread(tag_buf, 1, sizeof(tag_buf) - 1, file);
        tag_buf[n] = '\0';
        pclose(file);
        tag = strdup(tag_buf);
    }
    return tag;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    private_swid_gen_t this = {
        .generator = SWID_GENERATOR,
        .entity = "Example Corp",
        .regid = "example.com",
    };

    /* A malicious IMC reports a "software ID" containing shell
     * metacharacters instead of a plain identifier. */
    char *malicious_sw_id = "regid.2004-03.com.example`touch /tmp/pwned`";

    char *tag = generate_tag(&this, malicious_sw_id, NULL, NULL, 0, 0);
    free(tag);
    return 0;
}
