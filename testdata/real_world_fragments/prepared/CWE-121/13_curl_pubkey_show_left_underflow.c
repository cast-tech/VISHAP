/*
 * Repo: curl
 * Commit: ae291421984a266176df34f24d3a5e76d76ec7c8
 * CVE: none (pre-dates curl's modern CVE-tracking process; fixed 2011-01-01)
 * Original file: lib/ssluse.c
 * Original function: pubkey_show()
 *
 * Bug: pubkey_show() formats a raw public-key byte array as a colon-
 * separated hex string ("aa:bb:cc:...") into a fixed 1024-byte stack
 * buffer for TLS certificate-info reporting. It tracks remaining room in
 * `left` (initialized to sizeof(buffer) == 1024) and decrements it by 3
 * per byte written ("%02x:" is 3 chars). Each per-byte snprintf(ptr, left,
 * ...) is individually bounds-safe -- but once more than ~341 bytes
 * (1024/3) have been processed, `left` (a size_t) underflows below zero,
 * wrapping around to a huge unsigned value. From that point on, every
 * subsequent snprintf() believes it has enormous room to write into and
 * keeps writing through `ptr`, which has already walked past the end of
 * the 1024-byte buffer -- a stack buffer overflow driven by any public key
 * (e.g. an RSA/DSA key or fingerprint) longer than ~340 bytes.
 */
#include <cstdio>
#include <cstddef>
#include <cstring>

/* Reconstructed near-verbatim from lib/ssluse.c (pre-fix). */
static void pubkey_show(char *namebuf, size_t namebufsz,
                         const char *type, const char *name,
                         const unsigned char *raw, int len)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    char buffer[1024];
    size_t left = sizeof(buffer);
    int i;
    char *ptr = buffer;

    snprintf(namebuf, namebufsz, "%s(%s)", type, name);

    for (i = 0; i < len; i++) {
        snprintf(ptr, left, "%02x:", raw[i]); /* per-call bounds-checked... */
        ptr += 3;   /* ...but ptr/left are NOT re-derived from actual space:
                       once len > ~341, `left` underflows past 0 and wraps
                       to a huge size_t, and `ptr` has already walked off
                       the end of `buffer`. */
        left -= 3;
    }
    /* buffer now potentially corrupted well past its 1024-byte bound */
    /* --- BEFORE (vulnerable) snippet ends --- */
    (void)buffer;
}

int reproduce_bug(void)
{
    char namebuf[32];
    unsigned char raw[4096]; /* an attacker/server-supplied public key blob
                                 far larger than ~340 bytes */
    memset(raw, 0x5a, sizeof(raw));
    pubkey_show(namebuf, sizeof(namebuf), "RSA", "Public Key",
                raw, (int)sizeof(raw));
    return 0;
}
