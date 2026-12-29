/*
 * Repo: wireshark/wireshark
 * Commit: 28960d79cca262ac6b974f339697b299a1e28fef
 * CVE: CVE-2018-6836
 * Original file: wiretap/netmon.c
 * Original function: netmon_open()
 *
 * Bug: netmon_open() allocates a `struct netmonrec_comment` with
 * g_new() (the GLib equivalent of malloc() -- returns uninitialized
 * memory) rather than g_new0() (zero-initialized, like calloc()). Only
 * some of the struct's fields (numFramePerComment, frameOffset,
 * titleLength, ...) are explicitly set immediately afterward from the
 * parsed file header; other fields, notably a `title` pointer used
 * later, are left holding whatever garbage bytes the allocator handed
 * back. If a subsequent parse step in the same open sequence fails
 * before that pointer field is ever assigned, error-path cleanup
 * (netmonrec_comment_destroy()) reads and frees it as if it were a
 * valid heap pointer (or NULL) -- but it is actually uninitialized
 * memory, which can be an arbitrary value, causing a crash or worse
 * from a crafted .cap file.
 */
#include <stdlib.h>
#include <string.h>

struct netmonrec_comment {
    unsigned int numFramePerComment;
    unsigned int frameOffset;
    unsigned int titleLength;
    char *title; /* only set later, once the title bytes have been read */
};

/* GLib-style stand-ins */
static void *g_new_stub(size_t size) { return malloc(size); }          /* uninitialized */
static void *g_new0_stub(size_t size) { return calloc(1, size); }      /* zero-initialized */

static int read_title_bytes_stub(struct netmonrec_comment *rec, int simulate_failure)
{
    if(simulate_failure)
        return 0; /* parse error: never reaches "rec->title = ..." */
    rec->title = malloc(rec->titleLength);
    return 1;
}

static void netmonrec_comment_destroy(struct netmonrec_comment *rec)
{
    /* UAF/garbage-pointer free: rec->title may never have been assigned
       if read_title_bytes_stub() failed before setting it, and with
       g_new() (not g_new0()) it holds uninitialized memory, not NULL */
    free(rec->title);
    free(rec);
}

/* real code: netmon_open() */
static int netmon_open(unsigned int titleLength, int simulate_title_read_failure)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    struct netmonrec_comment *comment_rec =
        g_new_stub(sizeof(struct netmonrec_comment));
    /* BUG: g_new_stub() (models g_new(), i.e. malloc()) leaves every
       field, including `title`, uninitialized; should be g_new0_stub()
       (models g_new0(), i.e. calloc()) */
    comment_rec->numFramePerComment = 1;
    comment_rec->frameOffset = 0;
    comment_rec->titleLength = titleLength;
    /* --- BEFORE (vulnerable) snippet ends --- */

    if(!read_title_bytes_stub(comment_rec, simulate_title_read_failure)) {
        /* error path: comment_rec->title was never assigned and is
           uninitialized garbage, not NULL */
        netmonrec_comment_destroy(comment_rec);
        return 0;
    }

    netmonrec_comment_destroy(comment_rec);
    return 1;
}

void simulate_netmon_open_uninit_title_free(void)
{
    netmon_open(64, 1 /* force the failure path */);
}
