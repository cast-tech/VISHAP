/*
 * Repo: lighttpd/lighttpd1.4
 * Commit: 3d208504513664c67f6e96fb953e4df3a67bd64f ("Fix uninitialized
 * value in time struct after strptime")
 * CVE: none
 * Original file: src/http-header-glue.c
 * Original function: http_response_handle_cachable()
 *
 * Bug: When comparing an incoming "If-Modified-Since" request header
 * against a resource's Last-Modified time, http_response_handle_cachable()
 * parses both timestamps with strptime() into a plain, NOT
 * zero-initialized `struct tm tm;`, then feeds that same struct
 * straight to mktime():
 *
 *     struct tm tm;
 *     ...
 *     strptime(buf, "%a, %d %b %Y %H:%M:%S GMT", &tm);
 *     t_header = mktime(&tm);
 *
 * strptime() only fills in the fields that its format string actually
 * matches ("%a %d %b %Y %H:%M:%S" sets tm_wday/tm_mday/tm_mon/tm_year/
 * tm_hour/tm_min/tm_sec) -- it does NOT set tm_isdst. Since `tm` was
 * declared on the stack with no initializer, tm_isdst holds whatever
 * indeterminate value happened to be on the stack at that offset.
 * mktime() then reads tm_isdst to decide whether to apply a
 * daylight-saving-time adjustment before computing the epoch time: a
 * genuine use of an uninitialized variable (CWE-457) that can silently
 * shift the computed time_t by one hour depending on unrelated stack
 * garbage, corrupting the cache-validation comparison (`t_file >
 * t_header`) in either direction. The fix simply zeroes tm_isdst
 * before each strptime() call.
 *
 * Verification: the fragment below empirically demonstrates the
 * dependency on uninitialized stack content without relying on a
 * sanitizer (MemorySanitizer cannot see the read, since it happens
 * inside uncompiled libc's mktime()): it first clobbers the stack
 * region with a fixed non-zero byte pattern, then compares the
 * BEFORE (uninitialized `tm`) and FIXED (explicitly zeroed `tm`)
 * behavior for the identical input string and identical stack
 * garbage. Under a DST-observing TZ (America/New_York) for a July
 * date (well inside DST), the two computed `time_t` values differ by
 * exactly 3600 seconds -- concretely proving the uninitialized
 * tm_isdst field alters the result.
 */
#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

/* Simulates realistic non-zero stack garbage occupying the memory that
 * the next function's `struct tm tm;` will reuse. */
static void clobber_stack(void)
{
    volatile char junk[256];
    memset((void *)junk, 0xAB, sizeof(junk));
}

/* --- BEFORE (vulnerable) snippet begins: src/http-header-glue.c, http_response_handle_cachable() --- */
static time_t
parse_http_date_uninit(const char *buf)
{
    struct tm tm; /* CWE-457: not zero-initialized */

    if (NULL == strptime(buf, "%a, %d %b %Y %H:%M:%S GMT", &tm)) {
        return (time_t) -1;
    }
    /* strptime() never touches tm.tm_isdst -- mktime() below reads it
     * while still holding indeterminate stack content. */
    return mktime(&tm);
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* --- AFTER (fixed) snippet: the upstream one-line fix --- */
static time_t
parse_http_date_fixed(const char *buf)
{
    struct tm tm;

    tm.tm_isdst = 0; /* the actual upstream fix */
    if (NULL == strptime(buf, "%a, %d %b %Y %H:%M:%S GMT", &tm)) {
        return (time_t) -1;
    }
    return mktime(&tm);
}

int main(void)
{
    const char *date = "Sat, 23 Jul 2005 21:20:01 GMT"; /* well inside DST */
    time_t t_uninit, t_fixed;

    setenv("TZ", "America/New_York", 1);
    tzset();

    clobber_stack();
    t_uninit = parse_http_date_uninit(date);

    clobber_stack(); /* identical stack garbage for a fair comparison */
    t_fixed = parse_http_date_fixed(date);

    printf("uninitialized tm_isdst -> %ld\n", (long) t_uninit);
    printf("zeroed tm_isdst        -> %ld\n", (long) t_fixed);
    printf("difference             -> %ld seconds\n",
           (long) (t_uninit - t_fixed));

    /* On this platform/TZ, the uninitialized-garbage tm_isdst value
     * makes mktime() disagree with the correctly zeroed version by a
     * full DST hour, for byte-identical input and byte-identical
     * pre-call stack contents. */
    return (t_uninit == t_fixed) ? 0 : 1;
}
