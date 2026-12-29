/*
 * Repo: performancecopilot/pcp (Performance Co-Pilot)
 * Commit: d8a620f37b1db38ea1ead75a069d83d3d0ba97a2 ("libpcp_archive:
 * fix heap buffer overflow in pmaGetLog via integer underflow")
 * CVE: none (found while hardening pmlogextract against crafted
 * archives)
 * Original file: src/libpcp_archive/src/io.c
 * Original function: pmaGetLog()
 *
 * Bug: pmaGetLog() reads a 4-byte record-length "head" field from a
 * PCP archive file, then trusts it directly as the size to allocate
 * and fill:
 *
 *     sts = (int)__pmFread(&head, 1, sizeof(head), f);
 *     ...
 *     if ((lbuf = (__int32_t *)malloc(ntohl(head))) == NULL) { ... }
 *
 *     lbuf[0] = head;
 *     if ((sts = (int)__pmFread(&lbuf[1], 1, ntohl(head) - sizeof(head), f))
 *         != ntohl(head) - sizeof(head)) { ... }
 *
 * A crafted archive can supply `head` such that `ntohl(head)` is
 * smaller than `sizeof(head)` (4) -- e.g. `ntohl(head) == 1`.
 * `malloc(ntohl(head))` then allocates just 1 byte. The very next
 * line, `lbuf[0] = head;`, unconditionally stores the full 4-byte
 * `head` value into that buffer -- a CWE-122 heap-based buffer
 * overflow WRITE that happens before the (also-broken, unsigned-
 * underflowing) `ntohl(head) - sizeof(head)` read-size computation is
 * even reached. On stock glibc malloc this overwrite is silent (small
 * allocations are rounded up, so no immediate corruption is visible),
 * which is exactly why it went unnoticed until built with
 * AddressSanitizer. The fix adds an explicit
 * `ntohl(head) < 2 * sizeof(head)` rejection before ever calling
 * malloc().
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... WRITE of size 4 ... located 0
 * bytes to the right of a 1-byte region", matching the upstream
 * report exactly, at the `lbuf[0] = head;` line below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

typedef int __int32_t_pcp;

/* Simplified stand-in for __pmFread(): reads from an in-memory
 * "archive" buffer instead of a real file, but preserves the exact
 * short-read semantics the real function has. */
typedef struct { const unsigned char *data; size_t len; size_t pos; } archive_t;

static int
pcp_fread(void *dst, size_t unit, size_t n, archive_t *f)
{
    size_t want = unit * n;
    size_t avail = f->len - f->pos;
    size_t take = want < avail ? want : avail;
    memcpy(dst, f->data + f->pos, take);
    f->pos += take;
    return (int) (take / unit);
}

/* --- BEFORE (vulnerable) snippet begins: src/libpcp_archive/src/io.c, pmaGetLog() --- */
static int
pmaGetLog(archive_t *f, __int32_t_pcp **rbuf)
{
    __int32_t_pcp head;
    __int32_t_pcp *lbuf;
    int sts;

    sts = pcp_fread(&head, 1, sizeof(head), f);
    if (sts != sizeof(head))
        return -1;

    /* CWE-122: `head` (network byte order) is trusted directly as an
     * allocation size; a crafted archive can make ntohl(head) as
     * small as 1. */
    if ((lbuf = (__int32_t_pcp *) malloc(ntohl(head))) == NULL)
        return -1;

    lbuf[0] = head; /* CWE-122: unconditional 4-byte store into an
                        allocation that can be as small as 1 byte */

    *rbuf = lbuf;
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A crafted archive record whose 4-byte length header, in network
     * byte order, decodes to 1 -- exactly the "head=1 TYPE_DESC
     * record" the upstream report reproduces the bug with. */
    unsigned char record[4];
    __int32_t_pcp head_be = htonl(1);
    memcpy(record, &head_be, sizeof(head_be));

    archive_t f = { .data = record, .len = sizeof(record), .pos = 0 };
    __int32_t_pcp *lbuf = NULL;

    pmaGetLog(&f, &lbuf);

    printf("lbuf=%p\n", (void *) lbuf);
    free(lbuf);
    return 0;
}
