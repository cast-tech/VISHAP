/*
 * Repo: openssh/openssh-portable
 * Commit: e04fd6dde16de1cdc5a4d9946397ff60d96568db
 * CVE: CVE-2021-28041
 * Original file: ssh-agent.c
 * Original function: parse_key_constraints()
 *
 * Bug: parse_key_constraints() loops over a sequence of key-constraint
 * TLVs sent to ssh-agent over its request protocol. It declares a
 * single `char *ext_name = NULL;` shared across all loop iterations.
 * When it processes an SSH_AGENT_CONSTRAIN_EXTENSION constraint, it
 * allocates ext_name, uses it, and frees it at the end of that case --
 * without resetting it to NULL. If a *later* constraint in the same
 * request is malformed or invalid (e.g. "lifetime already set",
 * "confirm already set", an unknown constraint type), execution jumps
 * to the shared `err:` cleanup label, which unconditionally does
 * `free(ext_name);` again -- freeing the same already-freed allocation
 * a second time. Reachable by any local process with access to the
 * ssh-agent socket (including a forwarded agent on a malicious remote
 * host), by sending a constraint list containing a valid extension
 * constraint followed by an invalid constraint.
 */
#include <stdlib.h>
#include <string.h>

#define SSH_AGENT_CONSTRAIN_LIFETIME   1
#define SSH_AGENT_CONSTRAIN_CONFIRM    2
#define SSH_AGENT_CONSTRAIN_EXTENSION  3
#define SSH_AGENT_CONSTRAIN_UNKNOWN    99

typedef struct { const int *types; int count; int idx; } msg_reader_t;

static int next_ctype(msg_reader_t *m)
{
    if(m->idx >= m->count) return -1;
    return m->types[m->idx++];
}

static char *get_cstring_stub(const char *val)
{
    char *s = malloc(strlen(val) + 1);
    strcpy(s, val);
    return s;
}

/* real code: ssh-agent.c, parse_key_constraints() (pre-refactor shape) */
static int parse_key_constraints(msg_reader_t *m, int *death_set, int *confirm_set)
{
    int ctype;
    char *ext_name = NULL; /* shared across every loop iteration */

    while((ctype = next_ctype(m)) != -1) {
        switch(ctype) {
        case SSH_AGENT_CONSTRAIN_LIFETIME:
            if(*death_set) {
                goto err; /* malformed request: constraint repeated */
            }
            *death_set = 1;
            break;
        case SSH_AGENT_CONSTRAIN_CONFIRM:
            if(*confirm_set) {
                goto err;
            }
            *confirm_set = 1;
            break;
        case SSH_AGENT_CONSTRAIN_EXTENSION:
            /* --- BEFORE (vulnerable) snippet begins --- */
            ext_name = get_cstring_stub("sk-provider@openssh.com");
            /* ... use ext_name ... */
            free(ext_name);
            /* BUG: ext_name is not reset to NULL here */
            break;
            /* --- BEFORE (vulnerable) snippet ends --- */
        default:
        err:
            /* DOUBLE FREE: if a SSH_AGENT_CONSTRAIN_EXTENSION constraint
               was already processed (and its ext_name already freed)
               earlier in this same request, this frees it again */
            free(ext_name);
            return -1;
        }
    }
    return 0;
}

void simulate_ssh_agent_constraint_double_free(void)
{
    /* request: a valid extension constraint, followed by a repeated
       (invalid) lifetime constraint */
    int types[] = { SSH_AGENT_CONSTRAIN_EXTENSION, SSH_AGENT_CONSTRAIN_LIFETIME,
                     SSH_AGENT_CONSTRAIN_LIFETIME };
    msg_reader_t m = { types, 3, 0 };
    int death_set = 1; /* already set, so the second LIFETIME triggers "err" */
    int confirm_set = 0;

    parse_key_constraints(&m, &death_set, &confirm_set);
}
