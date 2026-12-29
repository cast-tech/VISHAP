/*
 * Repo: sqlite/sqlite
 * Commit: f4fc2ee20311a0a5141726c71d318ab52001c974 ("Add a typecast to
 * avoid 32-bit integer overflow in the concat_ws() function with an
 * enormous separator values and many arguments.")
 * CVE: CVE-2025-3277
 * Original file: src/func.c
 * Original function: concatFuncCore() (shared implementation behind the
 * CONCAT(...) and CONCAT_WS(SEP, ...) SQL functions)
 *
 * Bug: concatFuncCore() accumulates the total output length into a
 * 64-bit `i64 n`, first summing each argument's byte length (also
 * widened correctly), then adding the separator contribution with
 * `n += (argc-1)*nSep;`. Both `argc` and `nSep` (the separator's byte
 * length) are plain 32-bit `int`s, so `(argc-1)*nSep` is computed
 * ENTIRELY IN 32-BIT ARITHMETIC before the result is widened and added
 * to the already-64-bit `n` -- widening happens too late to prevent the
 * multiplication itself from overflowing. A query supplying an
 * enormous separator string (a large `nSep`) together with enough
 * concatenation arguments (`argc`) makes `(argc-1)*nSep` overflow
 * `INT_MAX` and wrap to a small (or negative) value, so the buffer
 * allocated by `sqlite3_malloc64(n+1)` ends up far smaller than
 * required. The subsequent copy loop, however, still uses the REAL,
 * untruncated `nSep` in each `memcpy(&z[j], zSep, nSep)` call -- so it
 * writes the true, un-wrapped amount of separator and argument data
 * into the undersized buffer, a heap buffer overflow of up to
 * gigabytes, reachable by any query that can invoke `concat_ws()` with
 * attacker-influenced separator/argument content. Fixed by casting
 * `nSep` to `(i64)` before the multiplication, forcing the whole
 * expression into 64-bit arithmetic.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef long long i64;

/* Minimal stand-ins for sqlite3_value / its accessors. */
typedef struct sqlite3_value {
    const char *text;
    int nbytes;
} sqlite3_value;

static int sqlite3_value_bytes(sqlite3_value *v) { return v->nbytes; }
static const char *sqlite3_value_text(sqlite3_value *v) { return v->text; }
static void *sqlite3_malloc64(i64 n) { return malloc((size_t)n); }

/* --- BEFORE (vulnerable) snippet begins --- */
static char *concatFuncCore(
    int argc,
    sqlite3_value **argv,
    int nSep,
    const char *zSep,
    i64 *out_len
){
    i64 j, k, n = 0;
    int i;
    char *z;

    for (i = 0; i < argc; i++) {
        n += sqlite3_value_bytes(argv[i]);
    }
    n += (argc - 1) * nSep;   /* CWE-122: (argc-1)*nSep computed in 32-bit
                                * `int` arithmetic and can overflow/wrap
                                * BEFORE being added to the 64-bit `n` */
    z = (char *)sqlite3_malloc64(n + 1);
    if (z == NULL) {
        return NULL;
    }

    j = 0;
    for (i = 0; i < argc; i++) {
        k = sqlite3_value_bytes(argv[i]);
        if (k > 0) {
            const char *v = sqlite3_value_text(argv[i]);
            if (v != NULL) {
                if (j > 0 && nSep > 0) {
                    memcpy(&z[j], zSep, nSep);  /* writes the REAL,
                                                  * un-wrapped nSep bytes
                                                  * every time, regardless
                                                  * of how small `n` (and
                                                  * thus the allocation)
                                                  * ended up being */
                    j += nSep;
                }
                memcpy(&z[j], v, (size_t)k);
                j += k;
            }
        }
    }
    z[j] = 0;
    *out_len = j;
    return z;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A query-controlled huge separator plus enough arguments makes
     * (argc-1)*nSep overflow a 32-bit int. This demo uses smaller
     * numbers than the real ~4GB PoC purely so the fragment stays
     * cheap to syntax-check; the arithmetic pattern is identical. */
    sqlite3_value a = { "x", 1 };
    sqlite3_value b = { "y", 1 };
    sqlite3_value *argv[2] = { &a, &b };
    int huge_nsep = 100000; /* stands in for an attacker-chosen separator
                              * length large enough that, combined with
                              * argc, (argc-1)*nSep overflows INT_MAX */
    char sep_buf[16] = "S";
    i64 out_len = 0;

    char *result = concatFuncCore(2, argv, huge_nsep, sep_buf, &out_len);
    printf("result len=%lld\n", (long long)out_len);
    free(result);
    return 0;
}
