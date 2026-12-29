/*
 * Repo: openldap/openldap (git.openldap.org, libraries/liblmdb --
 * OpenLDAP's bundled copy of LMDB, the Lightning Memory-Mapped Database)
 * Commit: 8e1fda8 (fix for bugs.openldap.org ITS#10421)
 * CVE: CVE-2026-22185
 * Original file: libraries/liblmdb/mdb_load.c
 * Original function: readline()
 *
 * Bug: mdb_load's readline() reads one line of the LMDB dump format
 * with `fgets(buf->mv_data, buf->mv_size, stdin)`, then computes
 * `len = strlen((char *)c1);` where `c1 == buf->mv_data`. It then
 * enters `while (c1[len-1] != '\n') { ... grow buffer, read more ... }`
 * to keep reading until a full line (ending in '\n') has been
 * accumulated. `len` is declared `size_t` (unsigned). A dump file line
 * that begins with an embedded NUL byte immediately after the leading
 * space marker makes `fgets()` deposit a zero-length C string into
 * `buf->mv_data` (the NUL terminates the string reading at offset 0),
 * so `strlen(c1) == 0`, i.e. `len == 0`. The very next expression,
 * `c1[len-1]`, then computes `len - 1` in unsigned arithmetic: `0u - 1`
 * wraps to `SIZE_MAX`, so `c1[len-1]` becomes `c1[SIZE_MAX]` --
 * pointer arithmetic that wraps back around to reading exactly ONE
 * BYTE BEFORE the start of the `buf->mv_data` heap allocation.
 * Reachable by anyone able to feed `mdb_load` a crafted/corrupted dump
 * file (e.g. restoring an untrusted or corrupted LMDB backup), causing
 * a crash (denial of service). Fixed by checking `if (!len) goto
 * badend;` immediately after computing `len`, before ever indexing
 * `c1[len-1]`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct MDB_val {
    size_t mv_size;
    void *mv_data;
} MDB_val;

static int Eof;
static void badend_msg(void) { fprintf(stderr, "unexpected end of input\n"); }

/* --- BEFORE (vulnerable) snippet begins --- */
static int readline(MDB_val *buf)
{
    unsigned char *c1;
    size_t len, l2;

    if (fgets((char *)buf->mv_data, (int)buf->mv_size, stdin) == NULL) {
        Eof = 1;
        return EOF;
    }

    c1 = buf->mv_data;
    len = strlen((char *)c1);   /* len == 0 if the line begins with a NUL */
    l2 = len;

    /* Is buffer too short? */
    while (c1[len-1] != '\n') {   /* CWE-127/CWE-191: len==0 makes
                                    * `len-1` wrap to SIZE_MAX, so
                                    * c1[len-1] reads one byte before
                                    * the start of buf->mv_data */
        buf->mv_data = realloc(buf->mv_data, buf->mv_size * 2);
        if (!buf->mv_data) {
            Eof = 1;
            fprintf(stderr, "out of memory, line too long\n");
            return EOF;
        }
        c1 = buf->mv_data;
        c1 += l2;
        if (fgets((char *)c1, (int)buf->mv_size + 1, stdin) == NULL) {
            Eof = 1;
            badend_msg();
            return EOF;
        }
        buf->mv_size *= 2;
        len = strlen((char *)c1);
        l2 += len;
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    MDB_val buf;
    buf.mv_size = 64;
    buf.mv_data = malloc(buf.mv_size);
    memset(buf.mv_data, 'X', buf.mv_size); /* pattern to make an
                                             * out-of-bounds read
                                             * observable under a
                                             * sanitizer */

    /* A crafted dump-file line consisting of a single NUL byte (fed on
     * stdin) makes fgets() deposit an empty C string, driving len to 0. */
    readline(&buf);

    free(buf.mv_data);
    return 0;
}
