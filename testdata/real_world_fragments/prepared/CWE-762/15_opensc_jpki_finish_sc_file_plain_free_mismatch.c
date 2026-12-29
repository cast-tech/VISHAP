/*
 * Repo: OpenSC/OpenSC
 * Commit: 12b4e677c5b6cb1e6f1b6eb3a67b6f6a2fa0a4ee
 *   ("card-jpki: Use sc_file_free() to release virtual MF")
 * CVE: none
 * Original file: src/libopensc/card-jpki.c
 * Original function: jpki_finish()
 *
 * Bug: the JPKI (Japanese national ID smart card) driver keeps a
 * virtual "master file" object, `drvdata->mf`, allocated by
 * `sc_file_new()` (a thin `calloc()` of the `sc_file_t` struct).
 * `sc_file_t` is NOT a flat, self-contained struct, though -- over its
 * lifetime OpenSC attaches several separately heap-allocated,
 * struct-owned members to it: a per-operation ACL entry linked list,
 * `sec_attr`, `prop_attr`, `type_attr`, and `encoded_content`.
 * OpenSC's own paired deallocator, `sc_file_free()`, walks and frees
 * every one of those before freeing the struct itself. The driver's
 * cleanup routine, however, released the virtual MF with the plain
 * general-purpose allocator instead of its type's actual deallocator:
 *
 *     if (drvdata) {
 *         if (drvdata->mf) {
 *             free(drvdata->mf);   // CWE-762: wrong deallocator
 *         }
 *         free(drvdata);
 *         card->drv_data = NULL;
 *     }
 *
 * `free(drvdata->mf)` only releases the outer `sc_file_t` struct --
 * every nested allocation `sc_file_new()`'s API contract expects
 * `sc_file_free()` to walk and release (ACL entries, `sec_attr`,
 * `prop_attr`, `type_attr`, `encoded_content`, whichever happen to be
 * populated by the time the driver detaches) is silently leaked
 * instead, and none of `sc_file_free()`'s own invariant-restoring
 * steps (clearing the magic tag, etc.) run either. Fixed by calling
 * `sc_file_free(drvdata->mf)`, the type's actual paired deallocator.
 */
#include <stdlib.h>
#include <stdio.h>

#define SC_MAX_AC_OPS 8
#define SC_FILE_MAGIC 0x1234

typedef struct sc_acl_entry { struct sc_acl_entry *next; } sc_acl_entry_t;

typedef struct {
    unsigned int magic;
    sc_acl_entry_t *acl[SC_MAX_AC_OPS];
    unsigned char *sec_attr;
    unsigned char *prop_attr;
    unsigned char *type_attr;
    unsigned char *encoded_content;
} sc_file_t;

typedef struct { sc_file_t *mf; } jpki_drv_data_t;

static sc_file_t *sc_file_new(void)
{
    sc_file_t *file = calloc(1, sizeof(sc_file_t));
    if (file)
        file->magic = SC_FILE_MAGIC;
    return file;
}

/* The type's real paired deallocator: releases every nested
 * allocation sc_file_new()'s API contract expects it to own. */
static void sc_file_free(sc_file_t *file)
{
    if (!file)
        return;
    for (int i = 0; i < SC_MAX_AC_OPS; i++) {
        sc_acl_entry_t *e = file->acl[i];
        while (e) {
            sc_acl_entry_t *next = e->next;
            free(e);
            e = next;
        }
    }
    free(file->sec_attr);
    free(file->prop_attr);
    free(file->type_attr);
    free(file->encoded_content);
    free(file);
}

/* --- BEFORE (vulnerable) snippet begins: card-jpki.c:jpki_finish() --- */
static void
jpki_finish(jpki_drv_data_t *drvdata)
{
    if (drvdata) {
        if (drvdata->mf) {
            /* CWE-762: releases only the outer sc_file_t struct via
             * the general-purpose allocator, bypassing this type's
             * own paired deallocator (sc_file_free()) and leaking
             * every nested allocation it owns. */
            free(drvdata->mf);
        }
        free(drvdata);
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    jpki_drv_data_t *drvdata = calloc(1, sizeof(*drvdata));
    drvdata->mf = sc_file_new();
    drvdata->mf->sec_attr = malloc(64);
    drvdata->mf->prop_attr = malloc(32);

    jpki_finish(drvdata); /* leaks sec_attr and prop_attr -- neither
                              is released by plain free() */

    printf("jpki_finish done (nested sc_file_t members leaked)\n");
    return 0;
}
