/*
 * Source: openssl
 * Commit: 3d7e7e7c48210b515ef5e05f4acf6dc58377331c
 * CVE: none
 * Original file: crypto/initthread.c (BEFORE / vulnerable
 * init_thread_deregister())
 *
 * Bug: on full teardown (all != 0, during OPENSSL_cleanup()), the global
 * glob_tevent_reg structure and its members are freed, but the global
 * pointer glob_tevent_reg itself is left pointing at the freed memory
 * (the AFTER fix adds `else glob_tevent_reg = NULL;`). Any later access to
 * the global (even from a misordered static destructor) reads freed memory.
 *
 * NOTE: the original diff hunk shown in the markdown source only covers a
 * couple of lines near the top of the function; the free of gtr/skhands
 * later in the function was NOT shown in the extracted diff. This fragment
 * reconstructs a minimal, plausible tail (freeing gtr's contents when
 * all != 0) so the dangling-global shape is locally visible, and adds an
 * explicit later read through the aliased global (glob_tevent_reg == gtr)
 * to demonstrate the same-function UAF a checker could catch if it tracks
 * that alias. This reconstructed tail is not verbatim original code.
 */

typedef struct stack_st_THREAD_EVENT_HANDLER_PTR STACK_OF_HANDLERS;

typedef struct global_tevent_registry_st {
    void *lock;
    STACK_OF_HANDLERS *skhands;
} GLOBAL_TEVENT_REGISTRY;

static GLOBAL_TEVENT_REGISTRY *glob_tevent_reg;

void init_thread_deregister(int all)
{
    GLOBAL_TEVENT_REGISTRY *gtr = glob_tevent_reg;
    int i;

    if (!all)
        CRYPTO_THREAD_write_lock(gtr->lock);
    for (i = 0; i < sk_THREAD_EVENT_HANDLER_PTR_num(gtr->skhands); i++) {
        /* deregister handler i ... */
    }

    if (all) {
        free(gtr->skhands);
        free(gtr); /* glob_tevent_reg (aliases gtr) is now dangling; not nulled */
    }

    if (all && glob_tevent_reg->skhands == NULL) /* UAF via stale global alias */
        return;
}
