/*
 * Repo: samba-team/samba
 * Commit: 28f10a89e6e9d605ba299b83f7244e8c11ddbc6e ("CVE-2015-0240: s3:
 * netlogon: Ensure we don't call talloc_free on an uninitialized
 * pointer.")
 * CVE: CVE-2015-0240
 * Original file: source3/rpc_server/netlogon/srv_netlog_nt.c
 * Original functions: _netr_ServerPasswordSet(),
 * netr_creds_server_step_check()
 *
 * Bug: `_netr_ServerPasswordSet()` declares `struct
 * netlogon_creds_CredentialState *creds;` as a plain, UNINITIALIZED
 * local (stack) variable and passes `&creds` as an out-parameter to
 * `netr_creds_server_step_check()`. That helper had an early-failure
 * path (a schannel-requirement check) that could return a non-OK status
 * before ever assigning through its `creds_out` out-parameter. On that
 * path, back in the caller, `creds` still holds whatever indeterminate
 * bytes were left on the stack by an earlier call frame -- not a valid
 * heap pointer. The caller's error handling nonetheless dereferences it
 * (`creds->computer_name` in a DEBUG/log line) and unconditionally
 * passes it to `TALLOC_FREE()`, i.e. `talloc_free()`, treating the
 * uninitialized stack garbage as a valid heap allocation to release.
 * Reachable pre-authentication over the Netlogon RPC pipe with a
 * crafted `ServerPasswordSet` request that drives the callee into its
 * early-failure path, giving a remote, unauthenticated attacker a
 * free()-on-uninitialized-pointer primitive -- rated critical (Samba's
 * own advisory: "may be exploitable remote code execution"). Fixed by
 * having `netr_creds_server_step_check()` unconditionally set
 * `*creds_out = NULL;` as its very first statement, and by
 * initializing `creds = NULL;` at its declaration in the caller.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int NTSTATUS;
#define NT_STATUS_OK 0
#define NT_STATUS_ACCESS_DENIED 1
#define NT_STATUS_IS_OK(s) ((s) == NT_STATUS_OK)

struct netlogon_creds_CredentialState {
    char computer_name[32];
    char account_name[32];
};

static void talloc_free_stub(void *p) { free(p); }
#define TALLOC_FREE(p) do { talloc_free_stub(p); (p) = NULL; } while (0)

/* Simplified stand-in for the real schannel_check_required() call inside
 * netr_creds_server_step_check(): models the pre-auth failure path that
 * can return an error before *creds_out is ever touched. */
static NTSTATUS schannel_check_required(int schannel_global_required,
                                         const char *computer_name)
{
    if (schannel_global_required && computer_name == NULL)
        return NT_STATUS_ACCESS_DENIED; /* early failure */
    return NT_STATUS_OK;
}

static NTSTATUS netr_creds_server_step_check(
    const char *computer_name,
    int schannel_global_required,
    struct netlogon_creds_CredentialState **creds_out)
{
    NTSTATUS status;

    /* --- BEFORE (vulnerable) snippet begins ---
     * The real fix inserts `if (creds_out) *creds_out = NULL;` right
     * here, before this early-return check, so every path leaves
     * *creds_out in a defined state. */
    status = schannel_check_required(schannel_global_required, computer_name);
    if (!NT_STATUS_IS_OK(status)) {
        return status; /* creds_out is never assigned on this path */
    }

    *creds_out = calloc(1, sizeof(**creds_out));
    if (*creds_out == NULL)
        return NT_STATUS_ACCESS_DENIED;
    strncpy((*creds_out)->computer_name, computer_name,
            sizeof((*creds_out)->computer_name) - 1);
    strncpy((*creds_out)->account_name, "MACHINE$",
            sizeof((*creds_out)->account_name) - 1);
    return NT_STATUS_OK;
}

/* _netr_ServerPasswordSet(): reachable directly over the Netlogon RPC
 * pipe, before schannel/session-key authentication is established. */
static NTSTATUS netr_server_password_set(const char *computer_name,
                                          int schannel_global_required)
{
    NTSTATUS status;
    struct netlogon_creds_CredentialState *creds; /* uninitialized: whatever
                                                     * garbage bytes were
                                                     * left on the stack by
                                                     * an earlier call frame */

    status = netr_creds_server_step_check(computer_name,
                                           schannel_global_required, &creds);

    if (!NT_STATUS_IS_OK(status)) {
        fprintf(stderr,
                "netr_server_password_set: step check failed for %s\n",
                creds->computer_name);  /* dereferences uninitialized ptr */
        TALLOC_FREE(creds);             /* frees uninitialized stack
                                          * garbage -- CWE-590 */
        return status;
    }

    fprintf(stderr, "netr_server_password_set: accepted for %s\n",
            creds->computer_name);
    TALLOC_FREE(creds);
    return status;
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* A crafted request with schannel_global_required=1 and a NULL/
     * disallowed computer_name drives the early-failure path, leaving
     * `creds` uninitialized when the caller frees it. */
    return (int)netr_server_password_set(NULL, 1);
}
