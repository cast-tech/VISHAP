/*
 * Repo: openssl
 * Commit: 63ff89ab71d38f03bb56603e4048a1dc143942b2
 * CVE: none
 * Original file: ssl/t1_trce.c (function ssl_print_extension)
 *
 * BEFORE (vulnerable) snippet: "if (plen > xlen + 1) return 0;" doesn't
 * stop "xlen -= plen + 1" from underflowing xlen (size_t) to a huge value
 * when plen is large relative to xlen, causing the while loop and
 * BIO_write() to read out-of-bounds memory.
 */

#include <stddef.h>

typedef struct bio_st BIO;

void BIO_indent(BIO *bio, int indent, int max);
int BIO_write(BIO *bio, const void *buf, int len);
int BIO_puts(BIO *bio, const char *str);

int ssl_print_extension_fragment(BIO *bio, int indent,
                                  const unsigned char *ext, size_t xlen)
{
    ext += 2;
    while (xlen > 0) {
        size_t plen = *ext++;

        if (plen > xlen + 1)
            return 0;
        BIO_indent(bio, indent + 2, 80);
        BIO_write(bio, ext, plen);
        BIO_puts(bio, "\n");
        ext += plen;
        xlen -= plen + 1;
    }
    return 1;
}
