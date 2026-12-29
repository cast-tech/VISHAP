/*
 * Repo: redis
 * Commit: 2ba0194fbe5820cab8602bfa633a7d27e97cabdd
 * CVE: none (GH #14932)
 * Original file: src/t_zset.c
 * Original function: zdiffAlgorithm2()
 *
 * Bug: the ZDIFF/ZDIFFSTORE "algorithm 2" set-subtraction loop calls
 * zuiSdsFromValue(), which can allocate a temporary SDS string held in
 * `zval` and mark the iterator's current value "dirty" (i.e. owned and
 * needing release). That release normally happens automatically the next
 * time zuiNext() is called on the same iterator. When the destination
 * cardinality reaches zero, the loop `break`s out early -- skipping that
 * next zuiNext() call -- so the dirty temporary SDS is never released.
 * zuiClearIterator(), called right after the loop, does not clean up a
 * still-dirty current value; only zuiNext() or an explicit
 * zuiDiscardDirtyValue() call does.
 */
#include <stdlib.h>

typedef struct { void *sdsval; int is_dirty; } zsetopval;
typedef struct { int dummy; } zsetopsrc;

static void zuiDiscardDirtyValue(zsetopval *val)
{
    if (val->is_dirty) { free(val->sdsval); val->sdsval = NULL; val->is_dirty = 0; }
}
static void zuiClearIterator(zsetopsrc *src) { (void)src; /* does NOT discard a still-dirty current value */ }
static int zuiNext(zsetopsrc *src, zsetopval *val) { (void)src; (void)val; return 0; }
static void zuiSdsFromValue(zsetopval *val)
{
    val->sdsval = malloc(16); /* temporary SDS */
    val->is_dirty = 1;
}
static void zsetRemoveFromSkiplist_stub(void *dst, void *ele) { (void)dst; (void)ele; }

void zdiffAlgorithm2_inner(zsetopsrc *src, long setnum, void *dstzset, size_t *cardinality)
{
    long j = 0;
    zsetopval zval = {0, 0};

    for (j = 0; j < setnum; j++) {
        if (!zuiNext(&src[j], &zval)) continue;
        zuiSdsFromValue(&zval);
        zsetRemoveFromSkiplist_stub(dstzset, zval.sdsval);
        (*cardinality)--;

        /* --- BEFORE (vulnerable) snippet begins --- */
        /* Exit if result set is empty as any additional removal
         * of elements will have no effect. */
        if (*cardinality == 0) break;   /* leaks zval's dirty temporary SDS: the
                                            zuiNext() call that would have
                                            discarded it never runs */
        /* --- BEFORE (vulnerable) snippet ends --- */
    }
    zuiClearIterator(&src[j > 0 ? j - 1 : 0]);
}
