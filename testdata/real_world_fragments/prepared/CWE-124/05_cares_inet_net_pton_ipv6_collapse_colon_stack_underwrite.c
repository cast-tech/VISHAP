/*
 * Repo: c-ares/c-ares
 * Commit: f22cc01039b6473b736d3bf438f56a2654cdf2b2 (merge fixing
 * GHSA-x6mf-cxr9-8q6v, rewriting inet_net_pton_ipv6() from OpenBSD)
 * CVE: CVE-2023-31130
 * Original file: src/lib/inet_net_pton.c
 * Original function: inet_net_pton_ipv6()
 *
 * Bug: inet_net_pton_ipv6() parses an IPv6 address with an optional
 * "::" run-of-zeros elision and an optional "/bits" CIDR suffix into a
 * fixed 16-byte stack buffer `tmp`. While scanning, if it sees "::" it
 * remembers the insertion point in `colonp`, and keeps writing
 * decoded 16-bit groups into `tmp` via `tp` -- bounds-checked against
 * `endp = tmp + NS_IN6ADDRSZ` (the FULL 16 bytes) at that stage. Once
 * scanning finishes, `words` (and therefore a NEW, potentially much
 * SMALLER `endp = tmp + 2*words`) is derived from the explicit
 * "/bits" suffix rather than from how many groups were actually
 * written before the "::". The code then "collapses" the elided zero
 * run by shifting the `n = tp - colonp` trailing bytes down to end at
 * this NEW, smaller `endp`:
 *
 *     for (i = 1; i <= n; i++) {
 *       *(endp - i) = *(colonp + n - i);
 *       *(colonp + n - i) = 0;
 *     }
 *
 * Nothing checks that `n` (the number of trailing bytes recorded
 * BEFORE the CIDR suffix shrank `endp`) actually fits between
 * `colonp` and the new `endp`. For input "0::00:00:00/2": scanning
 * writes 8 bytes before "::"'s continuation, then "/2" sets `bits=2`,
 * which computes `words=2` and `endp = tmp+4` -- far less than the
 * `tp - colonp == 6` bytes the shift loop tries to relocate. The loop
 * then computes `endp - i` for `i` up to 6, reaching `tmp - 1` and
 * `tmp - 2`: writes strictly BEFORE the start of the 16-byte stack
 * array `tmp[]`. Reachable via ares_set_sortlist()'s configuration
 * parsing, and directly by any external caller of the public
 * ares_inet_net_pton() API. Fixed by replacing this hand-rolled
 * collapse logic (in a wholesale rewrite pulled in from OpenBSD) with
 * bounds-respecting logic that rejects such inputs instead of
 * shifting them.
 */
#include <stdio.h>
#include <string.h>
#include <errno.h>

#define NS_IN6ADDRSZ 16
#define NS_INADDRSZ  4
#define NS_INT16SZ   2

typedef long ares_ssize_t;
#define aresx_sztoui(x) ((unsigned int)(x))
#define aresx_sztosi(x) ((int)(x))
#define SET_ERRNO(x) (errno = (x))

static int getbits(const char *src, int *bitsp)
{
    static const char digits[] = "0123456789";
    int n = 0, val = 0;
    char ch;
    while ((ch = *src++) != '\0') {
        const char *pch = strchr(digits, ch);
        if (pch != NULL) {
            if (n++ != 0 && val == 0) return 0;
            val *= 10;
            val += aresx_sztosi(pch - digits);
            if (val > 128) return 0;
            continue;
        }
        return 0;
    }
    if (n == 0) return 0;
    *bitsp = val;
    return 1;
}

static int getv4(const char *src, unsigned char *dst, int *bitsp)
{
    static const char digits[] = "0123456789";
    unsigned char *odst = dst;
    int n = 0;
    unsigned int val = 0;
    char ch;
    while ((ch = *src++) != '\0') {
        const char *pch = strchr(digits, ch);
        if (pch != NULL) {
            if (n++ != 0 && val == 0) return 0;
            val *= 10;
            val += aresx_sztoui(pch - digits);
            if (val > 255) return 0;
            continue;
        }
        if (ch == '.' || ch == '/') {
            if (dst - odst > 3) return 0;
            *dst++ = (unsigned char)val;
            if (ch == '/') return getbits(src, bitsp);
            val = 0; n = 0;
            continue;
        }
        return 0;
    }
    if (n == 0) return 0;
    if (dst - odst > 3) return 0;
    *dst = (unsigned char)val;
    return 1;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int
inet_net_pton_ipv6(const char *src, unsigned char *dst, size_t size)
{
    static const char xdigits_l[] = "0123456789abcdef",
                       xdigits_u[] = "0123456789ABCDEF";
    unsigned char tmp[NS_IN6ADDRSZ], *tp, *endp, *colonp;
    const char *xdigits, *curtok;
    int ch, saw_xdigit;
    unsigned int val;
    int digits;
    int bits;
    size_t bytes;
    int words;
    int ipv4;

    memset((tp = tmp), '\0', NS_IN6ADDRSZ);
    endp = tp + NS_IN6ADDRSZ;
    colonp = NULL;
    if (*src == ':')
        if (*++src != ':')
            goto enoent;
    curtok = src;
    saw_xdigit = 0;
    val = 0;
    digits = 0;
    bits = -1;
    ipv4 = 0;
    while ((ch = *src++) != '\0') {
        const char *pch;

        if ((pch = strchr((xdigits = xdigits_l), ch)) == NULL)
            pch = strchr((xdigits = xdigits_u), ch);
        if (pch != NULL) {
            val <<= 4;
            val |= aresx_sztoui(pch - xdigits);
            if (++digits > 4) goto enoent;
            saw_xdigit = 1;
            continue;
        }
        if (ch == ':') {
            curtok = src;
            if (!saw_xdigit) {
                if (colonp) goto enoent;
                colonp = tp;
                continue;
            } else if (*src == '\0')
                goto enoent;
            if (tp + NS_INT16SZ > endp) return 0;
            *tp++ = (unsigned char)((val >> 8) & 0xff);
            *tp++ = (unsigned char)(val & 0xff);
            saw_xdigit = 0;
            digits = 0;
            val = 0;
            continue;
        }
        if (ch == '.' && ((tp + NS_INADDRSZ) <= endp) &&
            getv4(curtok, tp, &bits) > 0) {
            tp += NS_INADDRSZ;
            saw_xdigit = 0;
            ipv4 = 1;
            break;
        }
        if (ch == '/' && getbits(src, &bits) > 0)
            break;
        goto enoent;
    }
    if (saw_xdigit) {
        if (tp + NS_INT16SZ > endp) goto enoent;
        *tp++ = (unsigned char)((val >> 8) & 0xff);
        *tp++ = (unsigned char)(val & 0xff);
    }
    if (bits == -1)
        bits = 128;

    words = (bits + 15) / 16;
    if (words < 2)
        words = 2;
    if (ipv4)
        words = 8;
    endp = tmp + 2 * words;    /* NEW, possibly much smaller endp, derived
                                * from the "/bits" suffix rather than from
                                * how much was scanned before "::" */

    if (colonp != NULL) {
        /* Since some memmove()'s erroneously fail to handle
         * overlapping regions, we'll do the shift by hand. */
        const ares_ssize_t n = tp - colonp;
        ares_ssize_t i;

        if (tp == endp)
            goto enoent;
        for (i = 1; i <= n; i++) {
            *(endp - i) = *(colonp + n - i); /* CWE-124: endp-i can land
                                               * before tmp[] when n
                                               * exceeds endp-colonp */
            *(colonp + n - i) = 0;
        }
        tp = endp;
    }
    if (tp != endp)
        goto enoent;

    bytes = (bits + 7) / 8;
    if (bytes > size)
        goto emsgsize;
    memcpy(dst, tmp, bytes);
    return bits;

enoent:
    SET_ERRNO(ENOENT);
    return -1;

emsgsize:
    SET_ERRNO(EMSGSIZE);
    return -1;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    unsigned char dst[16];
    /* "0::00:00:00/2": scanning writes 8 bytes before the CIDR suffix
     * shrinks `endp` down to tmp+4 via /2 -> words=2, but the
     * "::"-collapse loop still tries to relocate tp-colonp == 6
     * trailing bytes into that now much-smaller window, writing to
     * tmp[-1] and tmp[-2] -- one and two bytes before the start of
     * the stack array. */
    int bits = inet_net_pton_ipv6("0::00:00:00/2", dst, sizeof(dst));
    printf("bits=%d\n", bits);
    return 0;
}
