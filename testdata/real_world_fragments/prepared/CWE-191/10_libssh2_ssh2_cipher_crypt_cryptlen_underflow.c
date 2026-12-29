/*
 * Repo: libssh2/libssh2
 * Commit: a2ed82d40964bbc0d64cd717aa0a5a892117d2e6
 *   ("openssl: fix potential OOB read/write with AES-GCM in
 *   `ssh2_cipher_crypt()`")
 * CVE: CVE-2026-66033 (GHSA-c4f7-cvfc-33j7)
 * Original file: src/openssl.c
 * Original function: ssh2_cipher_crypt()
 * Bug: for AES-GCM ciphers, the length of the plaintext to encrypt is
 *   computed as
 *
 *       const int cryptlen = (unsigned int)blocksize - aadlen - authenticationtag;
 *
 *   where `blocksize` depends on the cipher/packet layout negotiated
 *   with the (potentially malicious) SSH peer during the handshake,
 *   and `aadlen`/`authenticationtag` are fixed overhead sizes (4 and
 *   `authlen` bytes respectively). The only guard was
 *   `assert(cryptlen >= 0);` -- which is compiled out entirely in
 *   non-debug (`NDEBUG`) release builds, the configuration libssh2 is
 *   normally shipped in. A malicious SSH server negotiating AES-GCM
 *   during handshake can arrange for `blocksize < aadlen +
 *   authenticationtag`, so the unsigned subtraction underflows and
 *   `cryptlen` wraps to a value near `UINT_MAX`. That huge value is
 *   then used to bound a `memcpy()`/encryption loop over the small,
 *   fixed-size stack buffer `buf`, causing an out-of-bounds read (and
 *   a near-SIZE_MAX-length copy) -- a pre-authentication crash/DoS,
 *   and potentially worse. Fixed by replacing the assert with a real
 *   runtime check (`if (blocksize > sizeof(buf) || blocksize <
 *   (size_t)(aadlen + authenticationtag)) return 1;`) executed in all
 *   build configurations, before the subtraction.
 * Fragment note: `ssh2_cipher_ctx`/`SSH2_CIPHER_T` collapsed to the
 *   fields that matter; the assert-only guard is preserved exactly as
 *   in the vulnerable version (and, like the real NDEBUG release
 *   build, has no effect here since `NDEBUG` is defined).
 */
#define NDEBUG /* matches libssh2's normal (non-debug) release build,
                  where assert() below compiles to nothing */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BUF_SIZE 64

/*
 * Models ssh2_cipher_crypt()'s AES-GCM length computation and the
 * subsequent bounded copy into `buf`.
 */
static void ssh2_cipher_crypt_aesgcm(size_t blocksize, int aadlen,
                                      int authenticationtag,
                                      const unsigned char *data)
{
    unsigned char buf[BUF_SIZE];

    /* --- BEFORE (vulnerable) snippet begins --- */
    const int cryptlen = (unsigned int) blocksize - aadlen - authenticationtag;

    assert(blocksize <= sizeof(buf));
    assert(cryptlen >= 0); /* compiled out under NDEBUG -- no real
                               protection in release builds */

    memcpy(buf, data, (unsigned int) cryptlen); /* huge/wrapped length
                                                    when cryptlen
                                                    underflowed: OOB
                                                    read of `data` and
                                                    OOB write into the
                                                    fixed-size `buf` */
    /* --- BEFORE (vulnerable) snippet ends --- */

    printf("encrypted %d bytes\n", cryptlen);
}

int main(void)
{
    unsigned char data[BUF_SIZE] = { 0 };

    /* Malicious server negotiates an AES-GCM packet layout where
       blocksize (4, from a crafted/short first block) is smaller than
       aadlen (4) + authenticationtag (16), driving the unsigned
       subtraction negative -> wraps to a huge value. */
    ssh2_cipher_crypt_aesgcm(/*blocksize=*/4, /*aadlen=*/4,
                              /*authenticationtag=*/16, data);
    return 0;
}
