/*
 * Repo: OpenPrinting/cups-filters
 * Commit: 8f274035756c04efeb77eb654e9d4c4447287d65 ("beh backend: Use
 * execv() instead of system() - CVE-2023-24805")
 * CVE: CVE-2023-24805
 * Original file: backend/beh.c
 * Original function: call_backend()
 *
 * Bug: the "beh" (Backend Error Handler) CUPS backend builds a single
 * shell command line with snprintf() by interpolating the destination
 * URI's scheme and several job arguments (job-title, job-user, job id,
 * copy count, options, and the spooled file name) directly into a
 * single-quoted argument list, then hands the whole string to system().
 * A print job with a forged job title/argument containing a single quote
 * can break out of the intended quoting and inject arbitrary shell
 * syntax; because "beh" typically runs as root as part of the CUPS
 * printing pipeline, this gives a network-reachable attacker (anyone who
 * can submit a job to a "beh"-backed printer) root command execution.
 * Fixed by dropping system() entirely in favor of building an argv[]
 * array and calling execv() after fork(), which passes each argument as
 * a separate string with no shell re-interpretation.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define CUPS_BACKEND_FAILED 1
#define CUPS_SERVERBIN "/usr/lib/cups"

static int
call_backend(char *uri,                 /* I - URI of final destination */
             int argc, char *argv[],    /* I - argv from the backend call:
                                            argv[1]=job-id, argv[2]=user,
                                            argv[3]=job-title (attacker
                                            controlled print-job metadata),
                                            argv[4]=copies, argv[5]=options */
             char *filename)            /* I - spooled data file name */
{
    const char *cups_serverbin;
    char scheme[1024], *ptr, cmdline[65536];
    int retval;

    /* --- BEFORE (vulnerable) snippet begins --- */
    strncpy(scheme, uri, sizeof(scheme) - 1);
    if (strlen(uri) > 1023)
        scheme[1023] = '\0';
    if ((ptr = strchr(scheme, ':')) != NULL)
        *ptr = '\0';

    if ((cups_serverbin = getenv("CUPS_SERVERBIN")) == NULL)
        cups_serverbin = CUPS_SERVERBIN;

    if (!strcmp(filename, "-")) {
        fprintf(stderr, "ERROR: beh: Direct output into a file not supported.\n");
        exit(CUPS_BACKEND_FAILED);
    }
    else
        snprintf(cmdline, sizeof(cmdline),
                 "%s/backend/%s '%s' '%s' '%s' '%s' '%s' %s",
                 cups_serverbin, scheme, argv[1], argv[2], argv[3],
                 /* copies count is "1" unless beh was called with a
                  * file name and not print data on stdin */
                 (argc == 6 ? "1" : argv[4]),
                 argv[5], filename);

    setenv("DEVICE_URI", uri, 1);

    fprintf(stderr, "DEBUG: beh: Executing backend command line \"%s\"...\n",
            cmdline);
    fprintf(stderr, "DEBUG: beh: Using device URI: %s\n", uri);

    retval = system(cmdline) >> 8;     /* shell command injection: any of
                                         * scheme/argv[1..5]/filename may
                                         * contain a single quote that
                                         * breaks out of its quoted slot */

    if (retval == -1)
        fprintf(stderr, "ERROR: Unable to execute backend command line: %s\n",
                strerror(errno));

    return retval;
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(int argc, char *argv[])
{
    if (argc < 7)
        return CUPS_BACKEND_FAILED;
    /* argv[6] is the device URI in the real backend's main(); simplified
     * here to demonstrate call_backend() in isolation. */
    return call_backend(argv[6], argc, argv, argv[argc - 1]);
}
