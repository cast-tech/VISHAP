/*
 * Repo: openssh/openssh-portable
 * Commit: 7ef3787c84b6b524501211b11a26c742f829af1a
 *   ("upstream: ban user/hostnames with most shell metacharacters")
 *   (OpenBSD-Commit-ID: 3b487348b5964f3e77b6b4d3da4c3b439e94b2d9)
 * CVE: CVE-2023-51385
 * Original file: ssh.c
 * Original function: main() (ssh(1) client entry point), which prior to
 *   this commit accepted the "host" and "options.user" strings parsed
 *   from the command line without validating their character set before
 *   storing them for later percent-expansion into ProxyCommand and other
 *   directives, which are ultimately handed to a shell ("/bin/sh -c ...").
 * Bug: ssh(1)'s hostname and remote-username arguments (parsed from the
 *   command line, or indirectly from things like a git "ssh://user@host"
 *   submodule URL that another untrusted tool passes through to ssh) were
 *   accepted with no character restrictions at all. Because these values
 *   are later substituted into shell-executed directives such as
 *   ProxyCommand via percent-expansion, a hostname or username containing
 *   shell metacharacters (backticks, ';', '|', '$', etc.) could inject
 *   arbitrary commands into that shell invocation. The fix added
 *   valid_hostname()/valid_ruser() allow-list checks and made ssh(1)
 *   fatal() out before ever using an unvalidated host/user string.
 * Fragment note: models the connection-setup path as a minimal function
 *   that expands a ProxyCommand template with the (here: unchecked) host
 *   and user strings and executes it via a shell, matching the real
 *   ssh_proxy_connect()-style flow; the valid_hostname()/valid_ruser()
 *   checks from the fix are intentionally omitted (that's the bug).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NI_MAXHOST 1025

struct ssh_options {
    char *user;             /* remote username, attacker-influenced */
    char *proxy_command;    /* e.g. "ssh -W %h:%p bastion" */
};

/* Stand-in for percent_expand(): substitutes %h -> host, %u -> user, in
   the proxy_command template, exactly as ssh_proxy_connect() does. */
static char *expand_proxy_command(const char *template, const char *host,
                                   const char *user)
{
    char buf[1024];
    size_t bi = 0;
    for (size_t i = 0; template[i] != '\0' && bi < sizeof(buf) - 1; i++) {
        if (template[i] == '%' && template[i + 1] == 'h') {
            bi += (size_t)snprintf(buf + bi, sizeof(buf) - bi, "%s", host);
            i++;
        } else if (template[i] == '%' && template[i + 1] == 'u') {
            bi += (size_t)snprintf(buf + bi, sizeof(buf) - bi, "%s", user);
            i++;
        } else {
            buf[bi++] = template[i];
        }
    }
    buf[bi] = '\0';
    return strdup(buf);
}

/* Stand-in for the shell-exec step in ssh_proxy_connect() (execvp of
   "/bin/sh" "-c" command, or, as modeled here, system()). */
static int run_proxy_command(const char *command)
{
    return system(command);
}

int ssh_connect(const char *host, struct ssh_options *options)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    /* Real ssh.c stored `host` and `options.user`, straight from argv,
       with no character-class validation at all before this point. */
    char *host_arg = strdup(host);
    char *user_arg = options->user ? strdup(options->user) : NULL;

    if (options->proxy_command != NULL) {
        char *cmd = expand_proxy_command(options->proxy_command, host_arg,
                                          user_arg ? user_arg : "");
        int rc = run_proxy_command(cmd);
        free(cmd);
        free(host_arg);
        free(user_arg);
        return rc;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    free(host_arg);
    free(user_arg);
    return 0;
}

int main(void)
{
    struct ssh_options options;
    options.user = "git";
    options.proxy_command = "nc %h %p"; /* simplified stand-in template */

    /* Hostname sourced from an untrusted git submodule URL, e.g.
       "example.com`touch /tmp/pwned`" */
    return ssh_connect("example.com`touch /tmp/openssh_pwned`", &options);
}
