/*
 * Repo: sqlite/sqlite
 * Commit: 9501a6451650d7dd19b616ce71a4b1fec45fdf64 ("Avoid ever writing
 *   before the start of an allocated buffer in the DIRECT_OVERFLOW_READ
 *   code. Fix for [e3a290961a6].")
 * CVE: none (internal correctness bug, SQLITE_DIRECT_OVERFLOW_READ
 *   performance path)
 * Original file: src/btree.c
 * Original function: accessPayload()
 * Bug: when reading a large TEXT/BLOB value that spans multiple
 *   overflow pages, and the SQLITE_DIRECT_OVERFLOW_READ optimization
 *   is enabled, accessPayload() can take a shortcut that reads
 *   directly from the database file into the caller's output buffer,
 *   bypassing the page cache. To do this it must temporarily borrow 4
 *   bytes immediately BEFORE the current output position (`pBuf[-4]`)
 *   to receive the overflow page's "next page number" field, saving
 *   and restoring whatever was already written there:
 *
 *       u8 aSave[4];
 *       u8 *aWrite = &pBuf[-4];
 *       memcpy(aSave, aWrite, 4);
 *       rc = sqlite3OsRead(fd, aWrite, a+4, ...);   / * WRITE at aWrite * /
 *       nextPage = get4byte(aWrite);
 *       memcpy(aWrite, aSave, 4);                    / * restore * /
 *
 *   The shortcut's eligibility conditions never checked that at least
 *   4 bytes had actually already been written into the output buffer
 *   before this point -- i.e. that `pBuf - 4` was still within the
 *   caller's allocation (`pBufStart`). For certain overflow-page
 *   layouts (a row whose first output byte coincides with the first
 *   byte of an overflow page), `pBuf` could be within the first 4 bytes
 *   of the allocation, so `aWrite = &pBuf[-4]` pointed before its start
 *   -- and `sqlite3OsRead()` then WROTE 4 bytes of file data there,
 *   before the start of the allocated output buffer. Fixed by adding a
 *   `&pBuf[-4] >= pBufStart` eligibility check (condition "7") before
 *   ever taking the shortcut.
 * Fragment note: `sqlite3OsRead()`/page-cache machinery reduced to the
 *   minimum needed to reproduce the missing-margin check; `pBufStart`
 *   models the true start of the caller's output allocation, exactly
 *   as the fix itself introduces it.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Stand-in for sqlite3OsRead(): reads `len` bytes of "file data"
   directly into `dst`, exactly as the real direct-overflow-read
   shortcut does. */
static void sqlite3OsRead(unsigned char *dst, size_t len)
{
    memset(dst, 0x42, len); /* representative overflow-page bytes */
}

/*
 * Models accessPayload()'s DIRECT_OVERFLOW_READ shortcut.
 */
static void accessPayload_direct_overflow_shortcut(unsigned char *pBufStart,
                                                     unsigned char *pBuf)
{
    unsigned char aSave[4];
    unsigned char *aWrite = &pBuf[-4];

    /* --- BEFORE (vulnerable) snippet begins --- */
    /* No check that aWrite (== &pBuf[-4]) is still within the caller's
       allocation (aWrite >= pBufStart) before using it. */
    memcpy(aSave, aWrite, 4);              /* OOB read when pBuf is
                                               within 4 bytes of
                                               pBufStart */
    sqlite3OsRead(aWrite, 4);              /* OOB WRITE: 4 bytes of file
                                               data land before the
                                               start of the output
                                               buffer */
    memcpy(aWrite, aSave, 4);              /* "restores" over memory
                                               that was never part of
                                               the buffer to begin with */
    /* --- BEFORE (vulnerable) snippet ends --- */

    (void) pBufStart;
}

int main(void)
{
    /* Output buffer for the row's TEXT/BLOB payload. */
    unsigned char buf[64];
    unsigned char *pBufStart = buf;

    /* A row layout where the first output byte coincides with the
       start of an overflow page: pBuf is only 2 bytes past
       pBufStart, so &pBuf[-4] lands 2 bytes before the buffer's
       start. */
    unsigned char *pBuf = pBufStart + 2;

    accessPayload_direct_overflow_shortcut(pBufStart, pBuf);

    printf("done\n");
    return 0;
}
