/*
 * Repo: GNU Bash (gnu.org/software/bash; official patch bash43-025)
 * Commit: official upstream patch "bash43-025" ("Under certain
 * circumstances, bash will execute user code while processing the
 * environment for exported function definitions.")
 * CVE: CVE-2014-6271 ("Shellshock")
 * Original file: variables.c
 * Original function: initialize_shell_variables()
 *
 * Bug: bash supports exporting shell FUNCTIONS across a fork/exec by
 * encoding them into the child's environment as a variable whose
 * VALUE looks like a function body, e.g. `foo=() { echo hi; }`. On
 * startup, initialize_shell_variables() scans the environment for any
 * value beginning with "() {", reconstructs "name () { ... }", and
 * calls parse_and_execute() on it so the function becomes callable --
 * a legitimate, long-standing feature. The vulnerable version passes
 * the ENTIRE reconstructed string to parse_and_execute() with no
 * restriction on what it is allowed to contain or how much of it gets
 * run: parse_and_execute() parses and executes every command in the
 * string, not just a single function definition. Because environment
 * variable VALUES routinely cross a privilege/trust boundary into
 * bash -- CGI request headers become HTTP_* variables under mod_cgi,
 * OpenSSH's ForceCommand and some DHCP clients set attacker-
 * influenced variables -- an attacker who controls a variable's value
 * can append arbitrary shell commands after the closing brace of a
 * syntactically valid (even trivial) function definition, e.g.
 * `() { :; }; echo pwned`, and have them executed immediately when
 * bash starts, with no invocation of the "function" ever required.
 * Fixed by adding SEVAL_FUNCDEF and SEVAL_ONECMD flags to this call
 * site so the parser accepts (and executes) exactly one function
 * definition and nothing else. (The initial fix for this issue was
 * itself later found incomplete, tracked separately as
 * CVE-2014-7169.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEVAL_NONINT 0x001
#define SEVAL_NOHIST 0x002

/* Stands in for bash's real fork/exec of a simple command. */
static void run_shell_command(const char *cmd)
{
    printf("  [exec] %s\n", cmd);
}

/* Drastically simplified stand-in for bash's real recursive-descent
 * shell parser/executor: parse_and_execute() parses `string` as a
 * sequence of ';'-separated simple commands and runs EVERY one of
 * them, in order -- exactly the property of the real function that
 * matters for this bug. The real fix (SEVAL_FUNCDEF | SEVAL_ONECMD)
 * would make this stop after the first command and reject anything
 * that isn't a function definition; this vulnerable version has
 * neither restriction and just runs the whole string. */
static void parse_and_execute(const char *string, const char *from_file, int flags)
{
    (void)from_file; (void)flags;
    char *copy = strdup(string);
    char *cmd = strtok(copy, ";");
    while (cmd) {
        while (*cmd == ' ') cmd++;
        if (*cmd)
            run_shell_command(cmd); /* every command in `string` runs,
                                      * not just the function def */
        cmd = strtok(NULL, ";");
    }
    free(copy);
}

/* --- BEFORE (vulnerable) snippet begins --- */
/* Simplified stand-in for initialize_shell_variables()'s exported-
 * function-import loop. */
static void import_function_from_env(const char *name, const char *value)
{
    if (strncmp(value, "() {", 4) != 0)
        return; /* value doesn't look like a function definition */

    char temp_string[4096];
    snprintf(temp_string, sizeof(temp_string), "%s %s", name, value);

    /* `value` comes verbatim from an environment variable an attacker
     * can set across a privilege boundary. Nothing here restricts
     * parse_and_execute() to consuming just the function definition,
     * so any trailing "; attacker-command" after its closing brace
     * runs too -- CWE-78. */
    parse_and_execute(temp_string, name, SEVAL_NONINT | SEVAL_NOHIST);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* An attacker-controlled environment variable (e.g. HTTP_USER_AGENT,
     * forwarded into the CGI environment by a web server) set to a
     * trivial function definition followed by a trailing command. */
    const char *name = "HTTP_USER_AGENT";
    const char *value = "() { :; }; echo VULNERABLE-trailing-command-executed";

    import_function_from_env(name, value);
    return 0;
}
