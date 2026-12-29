/*
 * Repo: openssl
 * Commit: 75cf123d9ea894bc4882f5b7cc72b89491edea78
 * CVE: none (resolves openssl/openssl#30284)
 * Original file: crypto/des/ofb64enc.c (function DES_ofb64_encrypt)
 *
 * BEFORE (vulnerable): `num` (an output/state parameter tracking a byte
 * offset, valid range 0-7, within an 8-byte keystream block) is never
 * validated before being used as an index `d[n]` into the 8-byte ivec
 * buffer. An out-of-range num (e.g. from a deserialized/attacker-influenced
 * cipher state) causes a stack-buffer over-read/over-write.
 */
#include <stdint.h>

typedef uint32_t DES_LONG;
typedef unsigned char DES_cblock[8];
typedef struct DES_key_schedule DES_key_schedule;

void DES_encrypt1(DES_LONG *data, DES_key_schedule *ks, int enc);

void DES_ofb64_encrypt(register const unsigned char *in,
    register unsigned char *out, long length,
    DES_key_schedule *schedule, DES_cblock *ivec, int *num)
{
    register DES_LONG v0, v1, t;
    register int n = *num;
    register long l = length;
    unsigned char *d = (unsigned char *)ivec; /* 8-byte keystream block */
    DES_LONG ti[2];

    while (l--) {
        if (n == 0) {
            ti[0] = ti[1] = 0;
            DES_encrypt1(ti, schedule, 1);
        }
        *(out++) = *(in++) ^ d[n];
        n = (n + 1) & 0x07;
    }
    v0 = v1 = t = 0;
    *num = n;
    (void)v0; (void)v1; (void)t;
}
