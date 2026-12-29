/*
 * Repo: mruby
 * Commit: b51b21fc63c9
 * CVE: CVE-2018-10199
 * Original file: mrbgems/mruby-io/src/io.c
 * Original function: mrb_io_initialize_copy()
 *
 * Bug: initialize_copy() frees the copy's existing struct mrb_io and allocates a new
 * one, and only afterwards looks up the ORIGINAL object's struct via
 * io_get_open_fptr(orig). When the script copies an IO onto itself (orig == copy) the
 * original's DATA_PTR still points at the block that was just freed, so the lookup
 * reads freed memory. The fix moves the io_get_open_fptr(orig) lookup before the
 * free.
 *
 * Minimal standalone extraction with stubbed mruby object model.
 */
#include <stdlib.h>

struct mrb_io {
    int fd;
};

typedef struct RData {
    struct mrb_io *data;
} mrb_value;

#define DATA_PTR(o) ((o)->data)

static struct mrb_io *mrb_io_alloc(void)
{
    return (struct mrb_io *)calloc(1, sizeof(struct mrb_io));
}

static void fptr_finalize(struct mrb_io *fptr) { fptr->fd = -1; }

static void mrb_free(void *p) { free(p); }

static struct mrb_io *io_get_open_fptr(mrb_value *obj)
{
    struct mrb_io *fptr = DATA_PTR(obj);
    if (fptr == NULL)
        return NULL;
    if (fptr->fd < 0) /* reads the (possibly freed) struct */
        return NULL;
    return fptr;
}

static void io_initialize_copy_old(mrb_value *copy, mrb_value *orig)
{
    struct mrb_io *fptr_copy;
    struct mrb_io *fptr_orig;

    /* --- BEFORE (vulnerable) snippet begins --- */
    fptr_copy = DATA_PTR(copy);
    if (fptr_copy != NULL) {
        fptr_finalize(fptr_copy);
        mrb_free(fptr_copy);
    }
    fptr_copy = mrb_io_alloc();
    fptr_orig = io_get_open_fptr(orig); /* orig == copy: DATA_PTR(orig) is freed */

    DATA_PTR(copy) = fptr_copy;
    fptr_copy->fd = fptr_orig ? fptr_orig->fd : -1;
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
    mrb_value io;
    DATA_PTR(&io) = mrb_io_alloc();
    if (DATA_PTR(&io) == NULL)
        return 1;
    DATA_PTR(&io)->fd = 3;
    io_initialize_copy_old(&io, &io); /* copy an IO onto itself */
    free(DATA_PTR(&io));
    return 0;
}
