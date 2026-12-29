/*
 * Repo: libarchive/libarchive
 * Commit: bff38efe8c110469c5080d387bec62a6ca15b1a5
 * CVE: CVE-2022-36227
 * Original file: libarchive/archive_write.c
 * Original functions: __archive_write_allocate_filter(),
 * archive_write_open2()
 *
 * Bug: __archive_write_allocate_filter() allocates a new filter struct
 * with calloc() and immediately begins initializing its fields
 * (f->archive = _a; ...) without checking whether calloc() returned
 * NULL. Its caller, archive_write_open2(), likewise takes the returned
 * client_filter and immediately dereferences it
 * (client_filter->open = ...) without a NULL check. Under memory
 * pressure, calloc() failing here leads directly to a NULL pointer
 * dereference while opening an archive for writing.
 */
#include <stdlib.h>

#define ARCHIVE_WRITE_FILTER_STATE_NEW 1
#define ARCHIVE_FATAL (-30)
#define ARCHIVE_OK 0

struct archive { int dummy; };

struct archive_write_filter {
    struct archive *archive;
    int state;
    struct archive_write_filter *next;
    int (*open)(struct archive_write_filter *);
    int (*write)(struct archive_write_filter *, const void *, unsigned);
    int (*close)(struct archive_write_filter *);
};

struct archive_write {
    struct archive archive;
    struct archive_write_filter *filter_first;
    struct archive_write_filter *filter_last;
    void *client_data;
};

static int archive_write_client_open_stub(struct archive_write_filter *f) { (void)f; return ARCHIVE_OK; }
static int archive_write_client_write_stub(struct archive_write_filter *f, const void *b, unsigned n) { (void)f;(void)b;(void)n; return 0; }
static int archive_write_client_close_stub(struct archive_write_filter *f) { (void)f; return ARCHIVE_OK; }

/* real code: archive_write.c, __archive_write_allocate_filter() */
static struct archive_write_filter *__archive_write_allocate_filter(struct archive *_a)
{
    struct archive_write *a = (struct archive_write *)_a;
    struct archive_write_filter *f;

    /* --- BEFORE (vulnerable) snippet begins --- */
    f = calloc(1, sizeof(*f));
    /* BUG: no NULL check on the calloc() result here */
    f->archive = _a;
    f->state = ARCHIVE_WRITE_FILTER_STATE_NEW;
    /* --- BEFORE (vulnerable) snippet ends --- */

    if(a->filter_first == NULL)
        a->filter_first = f;
    else
        a->filter_last->next = f;
    a->filter_last = f;
    return f;
}

/* real code: archive_write.c, archive_write_open2() */
int archive_write_open2(struct archive *_a, void *client_data)
{
    struct archive_write *a = (struct archive_write *)_a;
    struct archive_write_filter *client_filter;

    a->client_data = client_data;

    /* --- BEFORE (vulnerable) snippet begins --- */
    client_filter = __archive_write_allocate_filter(_a);
    /* BUG: no NULL check here either, before dereferencing client_filter */
    client_filter->open = archive_write_client_open_stub;
    client_filter->write = archive_write_client_write_stub;
    client_filter->close = archive_write_client_close_stub;
    /* --- BEFORE (vulnerable) snippet ends --- */

    return ARCHIVE_OK;
}

void simulate_archive_write_open_oom(void)
{
    struct archive_write a;
    a.archive.dummy = 0;
    a.filter_first = NULL;
    a.filter_last = NULL;

    archive_write_open2(&a.archive, NULL);
}
