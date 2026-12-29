/*
 * Repo: CZ-NIC/knot
 * Commit: e507fb11e2d261d4c8624febc3028a865d8a085d ("xdp-gun: use safer
 * alternative of popen because being root")
 * CVE: none
 * Original file: src/utils/knot-xdp-gun/main.c
 * Original function: ip_route_get()
 *
 * Bug: knot-xdp-gun (kxdpgun), a DNS load-generating benchmark tool
 * that runs as root (to use AF_XDP), resolves the outgoing route for
 * a target IP by shelling out to `ip route get`. ip_route_get() builds
 * the whole pipeline as one string with snprintf() and hands it to
 * popen(), which runs it via `/bin/sh -c`:
 *     snprintf(cmd, sizeof(cmd),
 *              "ip route get %s | grep -o ' %s [^ ]* '", ip_str, what);
 *     FILE *p = popen(cmd, "r");
 * `ip_str` is the destination-address string supplied on the command
 * line / parsed from the tool's target list, embedded into the shell
 * command with no quoting or validation. Since kxdpgun runs as root
 * for its AF_XDP raw-packet access, a target string containing shell
 * metacharacters (`;`, backticks, `$(...)`) results in root command
 * execution -- the fixed code's own inline comment on the replacement
 * call, "// hope ip_str gets not broken", underscores that the
 * original construction had no defense against exactly that. Fixed by
 * replacing the snprintf()+popen() shell pipeline with kpopenve(), a
 * pipe()+fork()+execve() helper that runs `/sbin/ip` directly with an
 * argv[] array (`{"ip", "route", "get", ip_str, NULL}`), so `ip_str` is
 * passed as inert argv data and the `grep` post-filtering is done in C
 * instead of a shell pipeline.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define KNOT_EOK 0
#define KNOT_ENOMEM (-1)
#define KNOT_ENOENT (-2)
#define KNOT_EMALF (-3)

/* --- BEFORE (vulnerable) snippet begins --- */
static int ip_route_get(const char *ip_str, const char *what, char **res)
{
    char cmd[50 + strlen(ip_str) + strlen(what)];
    /* CWE-78: `ip_str` (an attacker/user-influenced target address
     * string) is embedded unescaped into a shell pipeline, run as
     * root, via popen(). */
    (void)snprintf(cmd, sizeof(cmd),
                    "ip route get %s | grep -o ' %s [^ ]* '", ip_str, what);

    errno = 0;
    FILE *p = popen(cmd, "r");
    if (p == NULL) {
        return (errno != 0) ? KNOT_ENOMEM : KNOT_ENOMEM;
    }

    char check[16] = { 0 }, got[256] = { 0 };
    if (fscanf(p, "%15s%255s", check, got) != 2 ||
        strcmp(check, what) != 0) {
        int ret = feof(p) ? KNOT_ENOENT : KNOT_EMALF;
        pclose(p);
        return ret;
    }
    pclose(p);

    *res = strdup(got);
    return *res == NULL ? KNOT_ENOMEM : KNOT_EOK;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char *res = NULL;

    /* A crafted "target IP" string, as kxdpgun (running as root) would
     * receive from a command-line argument or a target/query list.
     * Command substitution keeps the rest of the "| grep ..." pipeline
     * syntactically valid while still running the injected command. */
    const char *malicious_target = "8.8.8.8`touch /tmp/pwned`";

    ip_route_get(malicious_target, "dev", &res);
    free(res);
    return 0;
}
