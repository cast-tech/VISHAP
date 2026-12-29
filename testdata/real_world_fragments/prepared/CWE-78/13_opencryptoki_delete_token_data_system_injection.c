/*
 * Repo: opencryptoki/opencryptoki
 * Commit: 61e51cb8112a5c3bad96b2f6d50560a411d78977 ("COMMON/TPM:
 * Remove use of system() to remove files")
 * CVE: none (proactive hardening fix; per the commit message, the
 * token-name field baked into the command is normally root-only via
 * opencryptoki.conf, but "might contain shell-injection characters")
 * Original file: usr/lib/common/loadsave.c
 * Original function: delete_token_data()
 *
 * Bug: to clear a PKCS#11 token's object store, delete_token_data()
 * builds a shell command line by directly concatenating the token's
 * configured data-store path and hands it to system():
 *
 *     asprintf(&cmd, "%s %s/%s/", DEL_CMD,
 *              tokdata->data_store, PK_LITE_OBJ_DIR); (wildcard-glob
 *              suffix and output redirection omitted here in the
 *              comment to avoid an unterminated-comment warning)
 *     if (system(cmd))
 *         TRACE_ERROR("system() failed.\n");
 *
 * `DEL_CMD` is the literal `"/bin/rm -f"`, but `tokdata->data_store`
 * is a directory path read from `opencryptoki.conf`'s per-token
 * configuration (the token's name is embedded in the resulting
 * path). Nothing here escapes or validates that path before it is
 * spliced into a string passed to `system()`, which runs it through
 * `/bin/sh -c`: any shell metacharacter in the configured path
 * (`;`, `$(...)`, backticks, `|`, `&&`) is interpreted by the shell
 * rather than treated as a literal filename component -- a classic
 * CWE-78 OS command injection via string concatenation into
 * system(). Fixed by removing the system()/DEL_CMD shell-out
 * entirely and replacing it with `remove_files_in_directory()`, which
 * uses `opendir()`/`readdir()`/`remove()` directly -- no shell
 * involved at all.
 *
 * Verification: compiled with gcc; the injected token-store path
 * below causes `system()` to execute an attacker-chosen command
 * (here, writing a marker file) in addition to (or instead of) the
 * intended `rm -f`, confirming the shell-injection mechanism.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEL_CMD "/bin/rm -f"
#define PK_LITE_OBJ_DIR "TOK_OBJ"

typedef struct {
    char data_store[256]; /* read from opencryptoki.conf's per-token config */
} tokdata_t;

/* --- BEFORE (vulnerable) snippet begins: usr/lib/common/loadsave.c,
 * delete_token_data() --- */
static int
delete_token_data(tokdata_t *tokdata)
{
    char *cmd = NULL;
    int rc = 0;

    /* CWE-78: tokdata->data_store is spliced directly into a shell
     * command line with no escaping/validation before system(). */
    if (asprintf(&cmd, "%s %s/%s/* > /dev/null 2>&1", DEL_CMD,
                 tokdata->data_store, PK_LITE_OBJ_DIR) < 0) {
        return -1;
    }

    if (system(cmd))
        fprintf(stderr, "system() failed.\n");

    free(cmd);
    return rc;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    tokdata_t tokdata;

    /* Simulates a token data-store path configured in
     * opencryptoki.conf that embeds shell metacharacters (the commit
     * message explicitly calls out that the token name feeding this
     * path "might contain shell-injection characters"). */
    snprintf(tokdata.data_store, sizeof(tokdata.data_store),
             "/var/lib/opencryptoki/tok; touch /tmp/pwned_by_data_store #");

    delete_token_data(&tokdata);

    return 0;
}
