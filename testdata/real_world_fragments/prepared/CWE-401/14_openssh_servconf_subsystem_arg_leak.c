/*
 * Repo: openssh-portable
 * Commit: 127a50f2c80572ed1a021feb11ecf941e92cbbef
 *   (OpenBSD-Commit-ID: fff3bbefd1b2c45c98cbe45c6b857b15d8a2d364)
 * CVE: none
 * Original file: servconf.c
 * Original function: process_server_config_line_depth() (Subsystem option
 * parsing)
 *
 * Bug: parsing a `Subsystem name command args` config line reads two
 * heap-allocated tokens, `arg` (the subsystem name) and `arg2` (the
 * remaining command line). The combined string is built with xasprintf()
 * into options->subsystem_args[...], `arg2` is freed afterward, but `arg`
 * itself is never freed -- leaking one string per `Subsystem` directive
 * parsed from sshd_config.
 */
#include <stdlib.h>
#include <string.h>

static void xasprintf(char **out, const char *fmt, const char *a, const char *sep, const char *b)
{
    (void)fmt;
    size_t len = strlen(a) + strlen(sep) + strlen(b) + 1;
    *out = malloc(len);
    if (*out) { strcpy(*out, a); strcat(*out, sep); strcat(*out, b); }
}
static void argv_consume(int *ac) { (*ac)--; }

struct ServerOptions {
    char **subsystem_args;
    int num_subsystems;
};

void subsystem_directive_case(struct ServerOptions *options, char *arg, char *arg2, int *ac)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    xasprintf(&options->subsystem_args[options->num_subsystems],
        "%s%s%s", arg, *arg2 == '\0' ? "" : " ", arg2);
    free(arg2);
    /* free(arg); -- missing: leaks the subsystem-name token every time a
       Subsystem line is parsed */
    argv_consume(ac);
    options->num_subsystems++;
    /* --- BEFORE (vulnerable) snippet ends --- */
}
