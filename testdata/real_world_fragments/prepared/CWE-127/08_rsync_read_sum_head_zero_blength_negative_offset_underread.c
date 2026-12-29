/*
 * Repo: RsyncProject/rsync
 * Commit: 3eeedf8d08178ff2f354c09be64eb0f56fa8454f ("daemon: robustness
 * against malicious-peer protocol input") -- one of the many hardening
 * fixes bundled into this commit is exactly the CWE-127 fix below.
 * CVE: CVE-2026-53792 (GHSA-cg57-rp9g-56hw)
 * Original file: io.c (read_sum_head(), the missing validation),
 * match.c (hash_search(), where the resulting negative offset is used)
 * Original functions: read_sum_head(), hash_search()
 *
 * Bug: rsync's checksum-header ("sum_head") protocol message carries
 * `count` (number of checksum blocks) and `blength` (the length of each
 * block) as peer-supplied 32-bit integers. `read_sum_head()` validated
 * `blength` was within `[0, max_blength]` but never rejected the
 * combination `count > 0 && blength == 0` -- a receiver is allowed to
 * claim it has one-or-more checksum blocks that are each zero bytes
 * long. Downstream, `hash_search()` (the sender-side delta-matching
 * loop that hunts for a receiver's block inside the local file being
 * transferred) treats a "match" of one of these zero-length blocks by
 * advancing its scan position with
 * `offset += s->sums[i].len - 1;` -- normally advancing forward by
 * `blength - 1` bytes, but with `s->sums[i].len == 0` this instead
 * SUBTRACTS one from `offset`. At the very start of the file (offset
 * == 0), this drives `offset` to -1, which is then handed straight to
 * `map_ptr()` to fetch file-buffer bytes at that position -- a
 * negative-offset access that reads memory before the start of the
 * mapped/allocated file buffer. A malicious rsync receiver (e.g. an
 * attacker-controlled or compromised destination host, or a hostile
 * "rsync://" daemon acting in receiver role) can trigger this against
 * an honest sender simply by sending a hand-crafted checksum header
 * with `count > 0, blength == 0`. Fixed by rejecting
 * `count && blength == 0` directly in `read_sum_head()`, before any of
 * this arithmetic can run.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef long int32;
typedef long long OFF_T;
#define MAX_BLOCK_SIZE (1 << 17)

struct sum_buf {
    OFF_T offset;
    int32 len;
    unsigned sum1;
};

struct sum_struct {
    int32 count;
    int32 blength;
    int32 s2length;
    int32 remainder;
    struct sum_buf *sums;
};

/* --- protocol input helpers (stand-ins for rsync's read_int()/exit_cleanup()) --- */
static int32 wire_ints[4];
static int wire_pos;
static int32 read_int(void) { return wire_ints[wire_pos++]; }
static void protocol_fatal(const char *msg) { fprintf(stderr, "%s\n", msg); exit(1); }

/* --- BEFORE (vulnerable) snippet begins ---
 * Real function: io.c: read_sum_head(). Validates count and blength
 * ranges individually, but never rejects count>0 with blength==0. */
static void read_sum_head(struct sum_struct *sum)
{
    sum->count = read_int();
    if (sum->count < 0)
        protocol_fatal("Invalid checksum count");

    sum->blength = read_int();
    if (sum->blength < 0 || sum->blength > MAX_BLOCK_SIZE)
        protocol_fatal("Invalid block length");
    /* MISSING: no check that (sum->count && sum->blength == 0) */

    sum->s2length = read_int();
    sum->remainder = read_int();
    if (sum->remainder < 0 || sum->remainder > sum->blength)
        protocol_fatal("Invalid remainder length");
}

/* Stand-in for match.c's map_ptr(): fetches `len` bytes of the mapped
 * source file starting at byte `offset`. In the real code this indexes
 * into an mmap()'d/buffered window over the file; here a plain heap
 * buffer models it directly. A negative `offset` reads before the
 * buffer's allocation. */
static const char *map_ptr(const char *file_buf, OFF_T offset, int32 len)
{
    (void)len;
    return file_buf + offset;  /* CWE-127: `offset` may be negative here */
}

/* Cut-down stand-in for match.c's hash_search(): models just the
 * scan-advance step that follows a "block matched" event, which is
 * where the real bug's negative-offset arithmetic happens. */
static void hash_search(struct sum_struct *s, const char *file_buf, OFF_T len)
{
    OFF_T offset = 0;
    int32 i = 0; /* the (only) checksum block the peer claims to have */

    if (s->count <= 0)
        return;

    /* A zero-length block (s->sums[i].len == 0, from blength == 0)
     * trivially "matches" at the very first offset the sender tries,
     * since MIN(blength, len-offset) == 0 == s->sums[i].len. */
    fprintf(stderr, "hash search: matched block i=%ld at offset=%lld\n",
            (long)i, (long long)offset);

    offset += s->sums[i].len - 1;      /* offset = 0 + (0 - 1) == -1 */

    {
        int32 k = (int32)(s->blength < (len - offset) ? s->blength : (len - offset));
        const char *map = map_ptr(file_buf, offset, k); /* offset == -1 */
        fprintf(stderr, "next scan byte (out-of-bounds): %d\n", (int)(unsigned char)*map);
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    struct sum_buf one_sum = { 0, 0, 0 }; /* len == 0: the crafted zero-length block */
    struct sum_struct s;
    char file_buf[64];

    memset(file_buf, 'A', sizeof file_buf);

    /* Simulated wire input from a malicious receiver:
     * count=1, blength=0, s2length=0, remainder=0 */
    wire_ints[0] = 1;
    wire_ints[1] = 0;
    wire_ints[2] = 0;
    wire_ints[3] = 0;
    wire_pos = 0;

    read_sum_head(&s);
    s.sums = &one_sum;

    hash_search(&s, file_buf, (OFF_T)sizeof file_buf);
    return 0;
}
