/*
 * Repo: openldap/openldap (git.openldap.org)
 * Commit: 0cee1ffb ("ITS#8655 fix double free on paged search with
 * pagesize 0")
 * CVE: CVE-2017-9287
 * Original file: servers/slapd/back-mdb/search.c
 * Original function: mdb_search()
 *
 * Bug: mdb_search() tracks the search's base entry in `base` (`base =
 * e;` once the base is located) and reuses the same local `e` while
 * walking scope-matching candidates -- including, for a base-scope or
 * one-level/subtree search whose first candidate happens to be the base
 * itself, re-pointing `e = base;` so `e` and `base` alias the same
 * entry object. When a client submits a search with the Paged Results
 * control and a requested page SIZE OF 0, the size-limit check
 * `rs->sr_nentries >= ps_size` (0 >= 0) is satisfied immediately, on the
 * very first candidate -- which, for this control-flow path, is the
 * base entry itself (`e == base`). The size-limit-hit branch
 * unconditionally called `mdb_entry_return(op, e)` to release that
 * entry and then jumped to `send_paged_response()` / `goto done`. The
 * function's shared `done:` cleanup path, however, ALSO unconditionally
 * calls `mdb_entry_return(op, base)` to release the base entry -- and
 * since `e` and `base` are the same pointer here, the entry is released
 * twice. Reachable by any authenticated (or anonymous, if the DIT
 * allows) directory client able to issue a Paged Results search with
 * PageSize=0, crashing `slapd` -- a remotely triggerable denial of
 * service. Fixed by skipping the size-limit branch's own
 * `mdb_entry_return(op, e)` whenever `e == base`, since the shared
 * `done:` cleanup will release `base` exactly once regardless.
 */
#include <stdio.h>
#include <stdlib.h>

typedef struct Entry {
    int id;
} Entry;

/* Stand-in for mdb_entry_return(): releases a fetched/cached entry back
 * to its backend (in the real code, decrements a refcount / frees a
 * cache-decoded copy; here a plain free() models the same "each entry
 * must be released exactly once" contract). */
static void mdb_entry_return(Entry *e)
{
    printf("mdb_entry_return: releasing entry id=%d (%p)\n", e->id, (void *)e);
    free(e);
}

struct paged_results_state {
    int ps_size; /* requested page size -- client-controlled, may be 0 */
};

/* --- BEFORE (vulnerable) snippet begins --- */
static void mdb_search(struct paged_results_state *ps, int use_paged_results,
                        int sr_nentries)
{
    Entry *base = malloc(sizeof(Entry));
    Entry *e;
    base->id = 1;

    /* Scope-matching walk: for this search's control-flow shape, the
     * first (and, here, only) scanned candidate IS the base entry, so
     * `e` ends up aliasing `base`. */
    e = base;

    if (use_paged_results) {
        /* check size limit */
        if (sr_nentries >= ps->ps_size) {   /* 0 >= 0 is true when ps_size==0 */
            mdb_entry_return(e);            /* frees `e`, which == `base` */
            e = NULL;
            printf("mdb_search: sending paged response, done early\n");
            goto done;
        }
    }

    printf("mdb_search: normal completion\n");

done:
    mdb_entry_return(base);   /* double free: `base` was already freed
                                * above when e aliased it */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    struct paged_results_state ps = { .ps_size = 0 }; /* attacker-chosen
                                                         * PageSize=0 */
    mdb_search(&ps, 1 /* use_paged_results */, 0 /* sr_nentries */);
    return 0;
}
