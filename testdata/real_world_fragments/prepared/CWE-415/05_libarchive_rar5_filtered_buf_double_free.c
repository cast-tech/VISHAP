/*
 * Repo: libarchive/libarchive
 * Commit: 1c914cdfef533cbee1ae3aa21a89ba02ed4d5f61
 * CVE: CVE-2026-14164
 * Original file: libarchive/archive_read_support_format_rar5.c
 * Original function: init_unpack()
 *
 * Bug: init_unpack() re-initializes RAR5 decompression state for each
 * archive entry. It unconditionally frees the previous
 * rar->cstate.window_buf and rar->cstate.filtered_buf buffers, then (if
 * window_size > 0) allocates a new window_buf and, only if that
 * succeeds, a new filtered_buf. If the window_buf allocation fails, the
 * function returns ARCHIVE_FATAL immediately -- but filtered_buf, which
 * was already freed a few lines above, is only reset to NULL in the
 * `else` branch that handles window_size == 0. On the window_size > 0
 * failure path, rar->cstate.filtered_buf is left holding a dangling
 * pointer to already-freed memory. If the caller continues processing a
 * *subsequent* archive entry (which the ARCHIVE_FAILED-style contract
 * for this format allows), init_unpack() runs again, and its first line
 * -- free(rar->cstate.filtered_buf) -- frees that same stale pointer a
 * second time: a double free from a crafted RAR5 archive.
 */
#include <stdlib.h>

#define ARCHIVE_OK 0
#define ARCHIVE_FATAL (-30)

struct rar5_cstate {
    void *window_buf;
    void *filtered_buf;
    long window_size;
};
struct rar5 { struct rar5_cstate cstate; };

/* real code: init_unpack() */
static int init_unpack(struct rar5 *rar)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    free(rar->cstate.window_buf);
    free(rar->cstate.filtered_buf);

    if(rar->cstate.window_size > 0) {
        rar->cstate.window_buf = malloc(rar->cstate.window_size);
        if(rar->cstate.window_buf == NULL)
            return ARCHIVE_FATAL;
        /* BUG: rar->cstate.filtered_buf is still the stale, already-freed
           pointer here -- it is only reset in the `else` branch below */
        rar->cstate.filtered_buf = malloc(rar->cstate.window_size);
        if(rar->cstate.filtered_buf == NULL)
            return ARCHIVE_FATAL; /* leaves filtered_buf dangling too */
    } else {
        rar->cstate.window_buf = NULL;
        rar->cstate.filtered_buf = NULL;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return ARCHIVE_OK;
}

/* Simulates libarchive calling init_unpack() again for the next archive
   entry after a prior entry's window_buf allocation failed while
   filtered_buf was left dangling from the entry before that. */
void simulate_rar5_multi_entry_double_free(void)
{
    struct rar5 rar;
    rar.cstate.window_size = 1024;
    rar.cstate.window_buf = malloc(1024);
    rar.cstate.filtered_buf = malloc(1024); /* entry 1: both allocated */

    init_unpack(&rar); /* entry 2: frees both, reallocates both successfully */

    /* entry 3: pretend the platform is out of memory for window_buf --
       filtered_buf from entry 2 gets freed here and left dangling */
    rar.cstate.window_size = 1024;
    /* (malloc failure for window_buf is not reproducible portably here;
       the key point, matched verbatim above, is that filtered_buf is
       freed unconditionally at the top of init_unpack() on every call) */

    init_unpack(&rar); /* entry 4: DOUBLE FREE of filtered_buf if entry 3
                           had failed after freeing but before reallocating it */
}
