/*
 * Repo: Exim/exim
 * Commit: 337e3505b0e6cd4309db6bf6062b33fa56e06cf8 ("Bugzilla #1106:
 * Don't pass DKIM compound log line as format string")
 * CVE: CVE-2011-1764
 * Original file: src/dkim.c
 * Original function: dkim_exim_verify_finish()
 *
 * Bug: after verifying a message's DKIM signature(s),
 * dkim_exim_verify_finish() builds a single compound log line
 * (`logmsg`) containing several fields taken from the DKIM-Signature
 * header of the *incoming, remote-attacker-controlled* email -- domain,
 * selector, canonicalization, algorithm, and (crucially) the optional
 * "identity" ("i=") tag. That assembled string was then passed directly
 * as the FORMAT STRING argument to `log_write()`, a printf-style
 * variadic logging function, instead of being passed as data via a
 * `"%s"` format: `log_write(0, LOG_MAIN, (char *)logmsg);`. Since the
 * DKIM "identity" tag (and, in principle, the domain/selector) can
 * contain arbitrary bytes including '%', a remote sender able to craft
 * a DKIM-signed (or DKIM-header-injected) message could embed printf
 * conversion specifiers there, letting them be interpreted by
 * `log_write()`'s underlying vfprintf-style formatting on every message
 * the receiving Exim server processed with DKIM verification enabled --
 * a remotely triggerable format-string bug reachable pre-authentication
 * against any Exim MTA doing DKIM verification. Fixed by passing a
 * constant `"DKIM: %s"` format with `logmsg` as its `%s` argument
 * instead of using `logmsg` itself as the format string.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define LOG_MAIN 1

/* Stand-in for Exim's log_write(): a printf-style variadic logging
 * function, exactly like the real one. */
static void log_write(int flags, int which, const char *format, ...)
{
    va_list ap;
    (void)flags; (void)which;
    va_start(ap, format);
    vfprintf(stderr, format, ap);
    va_end(ap);
}

struct pdkim_signature {
    const char *domain;     /* from the DKIM-Signature "d=" tag */
    const char *selector;   /* from the DKIM-Signature "s=" tag */
    const char *identity;   /* from the DKIM-Signature "i=" tag --
                              * attacker-controlled, may contain '%' */
    int canon_headers_relaxed;
    int canon_body_relaxed;
    const char *algo;
};

/* --- BEFORE (vulnerable) snippet begins --- */
static void dkim_exim_verify_finish(struct pdkim_signature *sig)
{
    char logmsg[512];

    snprintf(logmsg, sizeof(logmsg),
             "DKIM: d=%s s=%s c=%s/%s a=%s i=%s ",
             sig->domain, sig->selector,
             sig->canon_headers_relaxed ? "relaxed" : "simple",
             sig->canon_body_relaxed ? "relaxed" : "simple",
             sig->algo, sig->identity);

    /* logmsg embeds sig->identity (and domain/selector) verbatim, all
     * taken from the untrusted DKIM-Signature header of the message
     * just verified, yet is passed as a FORMAT STRING here rather than
     * as data. */
    log_write(0, LOG_MAIN, (char *)logmsg);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A crafted DKIM-Signature header with i=...%s%s%n... in its
     * identity tag is attacker-controlled input reaching log_write()
     * as a format string. */
    struct pdkim_signature sig = {
        .domain = "example.com",
        .selector = "sel1",
        .identity = "attacker%s%s%n@example.com",
        .canon_headers_relaxed = 1,
        .canon_body_relaxed = 0,
        .algo = "rsa-sha256",
    };

    dkim_exim_verify_finish(&sig);
    return 0;
}
