/*
 * Repo: curl/curl
 * Commit: 39ce47f219b09c380b81f89fe54ac586c8db6bde
 * CVE: CVE-2021-22898
 * Original file: lib/telnet.c
 * Original function: suboption()
 *
 * Bug: when building a TELNET NEW_ENV suboption from a user-supplied
 * `var=content` string (via CURLOPT_TELNETOPTIONS / the `-t` command
 * line option), the code parses it with
 * sscanf(v->data, "%127[^,],%127s", varname, varval) and used the
 * result unconditionally -- without checking that sscanf() actually
 * matched both conversions. If the input contains no comma (so the
 * "%127s" conversion never fires, e.g. a value of just "NAME" with no
 * "," and no content), sscanf() returns 1, not 2, and `varval` -- a
 * fixed-size stack buffer -- is left completely uninitialized. The code
 * then formats `varval` straight into the outgoing TELNET NEW_ENV
 * suboption sent to the remote server, leaking whatever uninitialized
 * stack memory happened to be there (a stack-memory-disclosure
 * information leak over a clear-text protocol).
 */
#include <stdio.h>
#include <string.h>

#define CURL_NEW_ENV_VAR   0
#define CURL_NEW_ENV_VALUE 1

struct telnet_var { char *data; struct telnet_var *next; };

static void send_bytes_stub(const char *buf, size_t len) { (void)buf; (void)len; }

/* real code: lib/telnet.c, suboption() */
static void suboption(struct telnet_var *telnet_vars)
{
    char temp[512];
    size_t len = 0;
    struct telnet_var *v;

    for(v = telnet_vars; v; v = v->next) {
        char varname[128];
        char varval[128];
        size_t tmplen = strlen(v->data) + 1;

        if(len + tmplen < sizeof(temp) - 6) {
            /* --- BEFORE (vulnerable) snippet begins --- */
            if(sscanf(v->data, "%127[^,],%127s", varname, varval)) {
                /* BUG: sscanf()'s return value (number of successful
                   conversions) is only checked for "truthy" (non-zero),
                   not compared against 2. If v->data has no comma, only
                   varname is filled in and varval is never touched --
                   yet it is used below as if fully initialized. */
                int n = snprintf((char *)&temp[len], sizeof(temp) - len,
                                  "%c%s%c%s", CURL_NEW_ENV_VAR, varname,
                                  CURL_NEW_ENV_VALUE, varval);
                if(n > 0)
                    len += (size_t)n;
            }
            /* --- BEFORE (vulnerable) snippet ends --- */
        }
    }

    send_bytes_stub(temp, len); /* leaks uninitialized stack bytes from varval */
}

void simulate_telnet_new_env_uninit_leak(void)
{
    struct telnet_var v = { "JUSTNAME_NO_COMMA", NULL }; /* attacker-controlled */
    suboption(&v);
}
