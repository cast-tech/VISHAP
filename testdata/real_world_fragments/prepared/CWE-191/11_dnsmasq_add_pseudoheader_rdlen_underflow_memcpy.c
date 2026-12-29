/*
 * Repo: dnsmasq (thekelleys.org.uk/gitweb, dnsmasq.git)
 * Commit: 897c113fda0886a28a986cc6ba17bb93bd6cb1c7 ("Security fix,
 * CVE-2017-14496, Integer underflow in DNS response creation.")
 * CVE: CVE-2017-14496
 * Original file: src/edns0.c
 * Original function: add_pseudoheader()
 *
 * Bug: when dnsmasq is configured with --add-mac, --add-cpe-id or
 * --add-subnet, incoming DNS requests that already carry an EDNS0 OPT
 * pseudo-RR are re-parsed so the requested option can be replaced.
 * `add_pseudoheader()` walks the OPT RR's option list -- each option
 * being a 4-byte header (2-byte code + 2-byte length) followed by
 * `len` bytes of data -- with a malformed-option guard,
 * `if (i + len > rdlen)`, that was meant to confirm the option (header
 * + data) actually fits within the remaining `rdlen` bytes of RDATA.
 * The check omitted the 4-byte option HEADER itself: it should have
 * been `i + 4 + len > rdlen`. A crafted DNS request can therefore
 * present an existing option, matching the code dnsmasq is about to
 * insert/replace, whose `len` satisfies `i + len <= rdlen` (passing the
 * buggy check) while `i + 4 + len > rdlen` (i.e. there isn't really
 * room for the header + data). The replace path then computes
 * `rdlen -= len + 4;`, which, with `len` large enough relative to the
 * true remaining `rdlen`, drives the signed `int rdlen` NEGATIVE. That
 * negative value is immediately used as `memcpy(p, p+len+4, rdlen -
 * i)`: `memcpy()`'s size parameter is `size_t` (unsigned), so a
 * negative `rdlen - i` is reinterpreted as an enormous unsigned byte
 * count -- an integer underflow driving a wild, effectively unbounded
 * `memcpy()` on the packet buffer, remotely triggerable by any client
 * able to send dnsmasq a crafted DNS request (no authentication
 * required). Fixed by changing the guard to `if (i + 4 + len > rdlen)`.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* --- BEFORE (vulnerable) snippet begins --- */
static void process_opt_options(unsigned char *datap, int rdlen_in,
                                 unsigned short optno)
{
    unsigned char *p = datap;
    int i, rdlen = rdlen_in;
    unsigned short code, len;

    for (i = 0; i + 4 < rdlen;) {
        code = (unsigned short)(p[0] << 8 | p[1]); p += 2;
        len  = (unsigned short)(p[0] << 8 | p[1]); p += 2;

        /* malformed option, delete the whole OPT RR and start again. */
        if (i + len > rdlen) {                 /* MISSING: should be
                                                  * i + 4 + len > rdlen */
            rdlen = 0;
            break;
        }

        if (code == optno) {
            p -= 4;
            rdlen -= len + 4;      /* CWE-191: can go negative when the
                                     * buggy check above let a too-large
                                     * `len` through */
            fprintf(stderr, "replacing option: new rdlen=%d, copying %d bytes\n",
                    rdlen, rdlen - i);
            memcpy(p, p + len + 4, (size_t)(rdlen - i)); /* `rdlen - i`
                                                            * negative,
                                                            * reinterpreted
                                                            * as a huge
                                                            * size_t */
            return;
        } else {
            p += len;
            i += len + 4;
        }
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A crafted OPT RR: rdlen=8 total, one option header claiming
     * code == optno (the option dnsmasq wants to replace) with a `len`
     * large enough to pass the buggy `i + len > rdlen` check (0 + 6 <= 8)
     * while `i + 4 + len > rdlen` (0 + 4 + 6 = 10 > 8) really doesn't fit. */
    unsigned char opt_rdata[64] = {
        0x00, 0x08,             /* code = optno (8, matches below) */
        0x00, 0x06,             /* len = 6 */
        'A','A','A','A','A','A' /* only 6 bytes actually follow, but the
                                  * declared rdlen (8) undercounts what
                                  * this option claims it needs */
    };

    process_opt_options(opt_rdata, 8 /* rdlen */, 8 /* optno */);
    return 0;
}
