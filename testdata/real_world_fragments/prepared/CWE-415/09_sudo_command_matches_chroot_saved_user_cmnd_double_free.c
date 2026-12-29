/*
 * Repo: sudo-project/sudo
 * Commit: 87ce69246869d9b9d69be278e29e0fc6a3cabdb9 ("Fix potential
 * double free for rules that include a CHROOT= option.")
 * CVE: CVE-2023-27320
 * Original file: plugins/sudoers/match_command.c
 * Original function: command_matches()
 *
 * Bug: when matching a sudoers rule that carries a per-rule `CHROOT=`
 * option, `command_matches()` saves the current `user_cmnd` pointer
 * into a local `saved_user_cmnd` before calling `set_cmnd_path(NULL)`,
 * which re-resolves the command path after (conceptually) pivoting into
 * the rule's chroot: on success (`status == FOUND`), `set_cmnd_path()`
 * itself frees the OLD `user_cmnd` string and reassigns `user_cmnd` to
 * a freshly allocated one -- but `saved_user_cmnd`, which still aliases
 * that now-freed old pointer, is only cleared to NULL on the FAILURE
 * path (`if (status != FOUND) saved_user_cmnd = NULL;`). When a
 * `sudoers` file has more than one rule matching the invoking user,
 * host, and runas-user, and (at least) the last matching rule carries a
 * `CHROOT=` option, sudo's rule-evaluation loop keeps `saved_user_cmnd`
 * around (non-NULL, already freed by `set_cmnd_path()`) across rules
 * and eventually frees it again as part of its own bookkeeping --
 * freeing the same allocation twice. Reachable by any sudoers
 * configuration using `CHROOT=`, triggerable by simply running a
 * command that matches more than one such rule. Fixed by saving
 * `user_cmnd` into `saved_user_cmnd`, immediately setting `user_cmnd =
 * NULL` before the call, and restoring `user_cmnd = saved_user_cmnd`
 * (clearing `saved_user_cmnd`) on the failure path instead -- so the
 * two variables never simultaneously alias a freed allocation.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FOUND 0
#define NOT_FOUND 1
#define NOT_FOUND_ERROR 2

static char *user_cmnd;

/* Simplified set_cmnd_path(): re-resolves the command for a rule's
 * CHROOT= option. On success it FREES the previous user_cmnd and
 * points user_cmnd at a freshly allocated string, exactly like the
 * real implementation. */
static int set_cmnd_path(const char *runchroot)
{
    char *new_cmnd = strdup("/usr/bin/ls"); /* re-resolved inside chroot */
    (void)runchroot;
    if (new_cmnd == NULL)
        return NOT_FOUND_ERROR;
    free(user_cmnd);
    user_cmnd = new_cmnd;
    return FOUND;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int command_matches_with_chroot(const char *runchroot,
                                        char **saved_user_cmnd_out)
{
    char *saved_user_cmnd;
    int status;

    /* Rule-specific runchroot, set user_cmnd and user_stat after pivot. */
    saved_user_cmnd = user_cmnd;         /* aliases the pointer
                                           * set_cmnd_path() is about to
                                           * free() on success */
    status = set_cmnd_path(runchroot);
    if (status != FOUND)
        saved_user_cmnd = NULL;

    *saved_user_cmnd_out = saved_user_cmnd;
    return status;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char *saved_from_rule1, *saved_from_rule2;

    user_cmnd = strdup("/usr/bin/id");

    /* Rule 1: "ALL = CWD=/ /bin/pwd" -- matches, no CHROOT=, no rechroot. */
    /* (modeled as a no-op for this minimal fragment) */

    /* Rule 2: "ALL = CHROOT=/ /bin/ls" -- also matches, has CHROOT=. */
    command_matches_with_chroot("/", &saved_from_rule1);
    /* saved_from_rule1 now aliases the ORIGINAL user_cmnd ("/usr/bin/id"),
     * which set_cmnd_path() already freed inside the call above. */

    /* A later matching rule (or the evaluation loop's own bookkeeping)
     * treats saved_from_rule1 as still owning a live allocation and
     * frees it when superseded. */
    command_matches_with_chroot("/", &saved_from_rule2);
    free(saved_from_rule1);   /* double free: already freed by
                                * set_cmnd_path() above */

    free(saved_from_rule2);
    free(user_cmnd);
    return 0;
}
