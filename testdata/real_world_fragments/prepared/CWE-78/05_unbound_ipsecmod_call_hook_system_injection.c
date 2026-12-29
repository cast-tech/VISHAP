/*
 * Repo: NLnetLabs/unbound
 * Commit: 09845779d5f2c96e3064ff398cad65c08357cfbf ("Fix CVE-2019-18934,
 * shell execution in ipsecmod.")
 * CVE: CVE-2019-18934
 * Original file: ipsecmod/ipsecmod.c
 * Original function: call_hook()
 *
 * Bug: when Unbound is built with `--enable-ipsecmod` and the
 * `ipsecmod-hook` option is configured, resolving a name whose answer
 * includes an IPSECKEY record makes `call_hook()` build a single shell
 * command line -- the configured hook path followed by the query name,
 * the IPSECKEY TTL, the resolved A/AAAA address(es), and the raw
 * IPSECKEY RDATA (stringified) -- and pass the whole thing to
 * `system()`. Both the query name and the IPSECKEY RDATA's "gateway"
 * field (when the gateway type is a domain name) are copied into the
 * command string verbatim, quoted but with NO shell-metacharacter
 * sanitization. Since the IPSECKEY RDATA comes directly from the DNS
 * ANSWER of a name being resolved, a malicious or spoofed upstream DNS
 * server can embed shell metacharacters (backticks, `$()`, `;`, ...) in
 * either the query name it is answering for or the IPSECKEY gateway
 * domain name it returns, achieving arbitrary command execution on the
 * resolver host the moment ipsecmod processes that answer -- fully
 * remote, no local user interaction required beyond the resolver doing
 * a lookup. Fixed by adding `domainname_has_safe_characters()` /
 * `ipseckey_has_safe_characters()` checks (allowing only digits,
 * letters, hyphen, dot, underscore) and rejecting the hook call
 * entirely if either the qname or the IPSECKEY gateway domain name
 * contains anything else.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal stand-in for sldns_str_print(): appends `text` to the buffer
 * pointed to by *sp, advancing *sp and shrinking *slenp, exactly like
 * the real helper -- with no character filtering of its own (that is
 * the caller's job, which this vulnerable version skips). */
static int append_str(char **sp, size_t *slenp, const char *text)
{
    int n = snprintf(*sp, *slenp, "%s", text);
    if (n < 0 || (size_t)n >= *slenp)
        return -1;
    *sp += n;
    *slenp -= (size_t)n;
    return n;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int call_hook(const char *hook_path,
                      const char *qname,           /* attacker-influenceable:
                                                      * the name being resolved */
                      long ipseckey_ttl,
                      const char *addr_str,         /* resolved A/AAAA text */
                      const char *ipseckey_gateway) /* from the untrusted
                                                      * IPSECKEY answer's
                                                      * RDATA -- fully
                                                      * attacker-controlled
                                                      * by a malicious/
                                                      * spoofed DNS server */
{
    char str[65535], *s = str;
    size_t slen = sizeof(str);

    memset(s, 0, slen);

    /* Copy the hook into the buffer. */
    append_str(&s, &slen, hook_path);
    append_str(&s, &slen, " ");
    /* Copy the qname into the buffer -- no character sanitization. */
    {
        char quoted[512];
        snprintf(quoted, sizeof(quoted), "\"%s\"", qname);
        append_str(&s, &slen, quoted);
    }
    append_str(&s, &slen, " ");
    /* Copy the IPSECKEY TTL into the buffer. */
    {
        char ttlbuf[64];
        snprintf(ttlbuf, sizeof(ttlbuf), "\"%ld\"", ipseckey_ttl);
        append_str(&s, &slen, ttlbuf);
    }
    append_str(&s, &slen, " ");
    /* Copy the A/AAAA record into the buffer. */
    {
        char quoted[512];
        snprintf(quoted, sizeof(quoted), "\"%s\"", addr_str);
        append_str(&s, &slen, quoted);
    }
    append_str(&s, &slen, " ");
    /* Copy the (untrusted) IPSECKEY gateway domain name into the
     * buffer -- again no character sanitization. */
    {
        char quoted[512];
        snprintf(quoted, sizeof(quoted), "\"%s\"", ipseckey_gateway);
        append_str(&s, &slen, quoted);
    }

    fprintf(stderr, "ipsecmod: hook command: '%s'\n", str);

    /* ipsecmod-hook should return 0 on success. */
    if (system(str) != 0)   /* shell command injection via qname or
                              * ipseckey_gateway */
        return 0;
    return 1;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A malicious upstream DNS server answers an IPSECKEY query with a
     * gateway (type 3, domain name) containing shell metacharacters. */
    const char *malicious_gateway = "x`touch /tmp/pwned`.example.com";

    call_hook("/usr/local/bin/ipsec-hook", "vpn.example.com",
              3600L, "203.0.113.5", malicious_gateway);
    return 0;
}
