/*
 * Repo: OpenSC/OpenSC
 * Commit: bdb89174cdb908b21ec39a4b67789f2ffc1e7abc
 *   ("Use sc_file_free() for freeing files")
 * CVE: none
 * Original file: src/pkcs15init/pkcs15-starcos.c
 * Original function: starcos_init_card()
 *
 * Bug: starcos_init_card() fetches the profile's "IPF" (internal
 * pool file) descriptor with `sc_profile_get_file(profile, "mf_ipf",
 * &ipf_file)`, which -- like every OpenSC "get me an sc_file_t"
 * helper -- returns an `sc_file_t*` allocated via `sc_file_new()`.
 * `sc_file_t` objects can accumulate several separately heap-allocated,
 * struct-owned members over their lifetime (a per-operation ACL entry
 * linked list, `sec_attr`, `prop_attr`, `type_attr`,
 * `encoded_content`); OpenSC's own paired deallocator,
 * `sc_file_free()`, walks and releases every one of them before
 * freeing the struct itself. On the "CREATE FILE" card-control-command
 * failure path, however, `ipf_file` was released with the plain
 * general-purpose allocator instead:
 *
 *     ret = sc_card_ctl(card, SC_CARDCTL_STARCOS_CREATE_FILE, &ipf_data);
 *     if (ret != SC_SUCCESS) {
 *         free(ipf_file);     // CWE-762: wrong deallocator
 *         return ret;
 *     }
 *
 * `free(ipf_file)` releases only the outer struct; any ACL entries
 * the profile-parsing step had already attached to `ipf_file->acl[]`
 * (set while computing the READ/WRITE/CREATE access conditions used
 * a few lines above, e.g. via `get_so_ac(ipf_file, SC_AC_OP_CREATE,
 * ...)`) are silently leaked -- their only reference was a pointer
 * field inside the struct `free()` just released whole. Fixed by
 * calling `sc_file_free(ipf_file)`, the type's actual paired
 * deallocator, on this error path (the same fix was applied to an
 * identical pattern in `starcos_create_dir()` in the same commit).
 */
#include <stdlib.h>
#include <stdio.h>

#define SC_MAX_AC_OPS 8
#define SC_FILE_MAGIC 0x1234
#define SC_SUCCESS 0
#define SC_AC_OP_CREATE 3

typedef struct sc_acl_entry { struct sc_acl_entry *next; unsigned method; } sc_acl_entry_t;

typedef struct {
    unsigned int magic;
    unsigned int id;
    sc_acl_entry_t *acl[SC_MAX_AC_OPS];
} sc_file_t;

static sc_file_t *sc_file_new(void)
{
    sc_file_t *file = calloc(1, sizeof(sc_file_t));
    if (file)
        file->magic = SC_FILE_MAGIC;
    return file;
}

/* The type's real paired deallocator: releases every ACL entry
 * sc_file_new()'s API contract expects it to own. */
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
    free(file);
}

/* Attaches a new ACL entry to the file, exactly as get_so_ac() does
 * while computing STARCOS access conditions. */
static void attach_acl_entry(sc_file_t *file, int op, unsigned method)
{
    sc_acl_entry_t *e = malloc(sizeof(*e));
    e->method = method;
    e->next = file->acl[op];
    file->acl[op] = e;
}

/* --- BEFORE (vulnerable) snippet begins: pkcs15-starcos.c:starcos_init_card() --- */
static int
starcos_init_card_create_ipf(sc_file_t *ipf_file, int create_file_failed)
{
    int ret = create_file_failed ? -1 /* SC error */ : SC_SUCCESS;

    if (ret != SC_SUCCESS) {
        /* CWE-762: releases only the outer sc_file_t struct via the
         * general-purpose allocator, bypassing this type's own paired
         * deallocator (sc_file_free()) and leaking every ACL entry
         * already attached to ipf_file->acl[]. */
        free(ipf_file);
        return ret;
    }

    sc_file_free(ipf_file);
    return ret;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    sc_file_t *ipf_file = sc_file_new();
    ipf_file->id = 0x1234;

    /* Access conditions computed for the IPF before the CREATE FILE
     * card-control command runs, exactly as starcos_init_card() does
     * via get_so_ac(ipf_file, SC_AC_OP_CREATE, ...). */
    attach_acl_entry(ipf_file, SC_AC_OP_CREATE, 0x01);

    /* The card-control command fails -- takes the error path that
     * releases ipf_file with the wrong deallocator. */
    int ret = starcos_init_card_create_ipf(ipf_file, /*create_file_failed=*/1);

    printf("starcos_init_card_create_ipf ret=%d (ACL entry leaked)\n", ret);
    return 0;
}
