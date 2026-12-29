/*
 * Repo: libarchive/libarchive
 * Commit: b8592ecba2f9e451e1f5cb7ab6dcee8b8e7b3f60
 * CVE: CVE-2019-18408
 * Original file: libarchive/archive_read_support_format_rar.c
 * Original function: archive_read_format_rar_read_data()
 *
 * Bug: when read_data_compressed() returns ARCHIVE_FAILED for a RAR
 * "good"/"best" compression-method entry, the caller is allowed by
 * libarchive's API contract to continue reading subsequent archive
 * headers using the same `struct archive_read` -- but on that failure
 * path, rar->ppmd7_context (a PPMd7 decoder object referencing internal
 * decoder memory) was freed via Ppmd7_Free() without also resetting
 * rar->start_new_table. Since start_new_table stays 0, the next entry's
 * processing believes the ppmd7_context is still a live, initialized
 * decoder and reuses/dereferences it without reallocating -- a
 * use-after-free reachable from a crafted RAR archive (found by
 * OSS-Fuzz).
 */
#include <stdlib.h>

#define ARCHIVE_OK 0
#define ARCHIVE_WARN (-20)
#define ARCHIVE_FAILED (-25)

typedef struct { int initialized; } CPpmd7;

struct rar_state {
    CPpmd7 ppmd7_context;
    char start_new_table;   /* if set, next entry must reinitialize ppmd7_context */
    int compression_method;
};

#define COMPRESS_METHOD_GOOD 1
#define COMPRESS_METHOD_BEST 2

static void Ppmd7_Free_stub(CPpmd7 *p) { p->initialized = 0; }

static int read_data_compressed_stub(struct rar_state *rar)
{
    (void)rar;
    return ARCHIVE_FAILED; /* simulates a crafted/corrupt compressed stream */
}

/* uses the decoder again on a later call, assuming it is still valid
   unless start_new_table says otherwise -- mirrors the real decoder's
   "reinitialize if needed" logic elsewhere in the same file */
static void ppmd7_decode_symbol_stub(CPpmd7 *p)
{
    /* UAF: dereferences freed decoder state if the caller thought it was
       still initialized */
    (void)p->initialized;
}

int archive_read_format_rar_read_data(struct rar_state *rar)
{
    int ret;

    switch(rar->compression_method) {
    case COMPRESS_METHOD_GOOD:
    case COMPRESS_METHOD_BEST:
        ret = read_data_compressed_stub(rar);
        /* --- BEFORE (vulnerable) snippet begins --- */
        if(ret != ARCHIVE_OK && ret != ARCHIVE_WARN)
            Ppmd7_Free_stub(&rar->ppmd7_context);
            /* BUG: rar->start_new_table is not set here, so the next call
               believes ppmd7_context is still a valid, live decoder */
        /* --- BEFORE (vulnerable) snippet ends --- */
        break;
    default:
        ret = ARCHIVE_OK;
        break;
    }

    if(!rar->start_new_table)
        ppmd7_decode_symbol_stub(&rar->ppmd7_context);

    return ret;
}
