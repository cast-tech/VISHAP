/*
 * Repo: sqlite/sqlite
 * Commit: 525326ef72799d59eff6fa423c19e4ce27e07100 ("Fix a problem in
 * UPDATE FROM in which it tries to free using sqlite3_free() instead
 * of sqlite3DbFree().")
 * CVE: none (internal correctness bug, part of adding UPDATE...FROM)
 * Original file: src/build.c
 * Original function: sqlite3SrcListAppendList()
 *
 * Bug: SQLite maintains two separate allocator families that must not
 * be mixed: the generic, public `sqlite3_malloc()`/`sqlite3_free()` API
 * (unaware of any particular database connection), and the
 * per-connection `sqlite3DbMalloc*()`/`sqlite3DbFree()` family, which
 * allocates against a specific `sqlite3*` handle's memory accounting
 * and lookaside allocator. `sqlite3SrcListAppendList()` merges a second
 * `SrcList` (`p2`, itself allocated -- like all `SrcList` objects in the
 * parser -- via the connection-scoped `sqlite3DbMalloc*()` family, tied
 * to `pParse->db`) into a first one (`p1`): it `memcpy()`s `p2`'s array
 * contents into `p1`'s enlarged storage, and then must release the
 * now-empty outer `p2` struct itself. It did so with `sqlite3_free(p2)`
 * -- the generic, connection-UNAWARE allocator -- instead of
 * `sqlite3DbFree(pParse->db, p2)`. Freeing a connection-scoped
 * (possibly lookaside-backed) allocation through the generic allocator
 * corrupts SQLite's internal memory-accounting/lookaside bookkeeping
 * for that connection, reachable via any `UPDATE ... FROM` statement
 * joining more than one additional table (the feature this bug shipped
 * with). Fixed by changing the release call to
 * `sqlite3DbFree(pParse->db, p2)`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct sqlite3 {
    int lookaside_used; /* per-connection allocator bookkeeping that only
                          * sqlite3DbFree() knows how to correctly
                          * update/reverse */
} sqlite3;

struct SrcList_item {
    const char *name;
};

typedef struct SrcList {
    int nSrc;
    struct SrcList_item a[1];
} SrcList;

typedef struct Parse {
    sqlite3 *db;
} Parse;

/* Generic, connection-UNAWARE allocator (the public sqlite3_malloc/free
 * API family). */
static void *sqlite3_malloc(size_t n) { return malloc(n); }
static void sqlite3_free(void *p) { free(p); }

/* Connection-scoped allocator family: tracks/updates `db`'s own
 * bookkeeping (lookaside pool, memory limit accounting) -- the ONLY
 * correct way to release something allocated through
 * sqlite3DbMalloc*(). */
static void *sqlite3DbMallocRawNN(sqlite3 *db, size_t n)
{
    void *p = malloc(n);
    if (p) db->lookaside_used++;
    return p;
}
static void sqlite3DbFree(sqlite3 *db, void *p)
{
    if (p) db->lookaside_used--;
    free(p);
}

static SrcList *sqlite3SrcListEnlarge(Parse *pParse, SrcList *p1,
                                       int nExtra, int idx)
{
    (void)idx;
    size_t newsz = sizeof(SrcList) +
                   (size_t)(p1->nSrc + nExtra - 1) * sizeof(struct SrcList_item);
    SrcList *pNew = (SrcList *)sqlite3DbMallocRawNN(pParse->db, newsz);
    if (pNew) {
        memcpy(pNew, p1, sizeof(SrcList) +
               (size_t)(p1->nSrc - 1) * sizeof(struct SrcList_item));
        pNew->nSrc = p1->nSrc + nExtra;
        sqlite3DbFree(pParse->db, p1);
    }
    return pNew;
}

static void sqlite3SrcListDelete(sqlite3 *db, SrcList *p)
{
    sqlite3DbFree(db, p);
}

/* --- BEFORE (vulnerable) snippet begins --- */
/*
** Append the contents of SrcList p2 to SrcList p1 and return the resulting
** SrcList. Or, if an error occurs, return NULL. In all cases, p1 and p2
** are deleted by this function.
*/
static SrcList *sqlite3SrcListAppendList(Parse *pParse, SrcList *p1, SrcList *p2)
{
    if (p2) {
        SrcList *pNew = sqlite3SrcListEnlarge(pParse, p1, p2->nSrc, 1);
        if (pNew == 0) {
            sqlite3SrcListDelete(pParse->db, p2);
        } else {
            p1 = pNew;
            memcpy(&p1->a[1], p2->a,
                   (size_t)p2->nSrc * sizeof(struct SrcList_item));
            sqlite3_free(p2);  /* CWE-762: p2 was allocated via the
                                 * connection-scoped sqlite3DbMalloc*()
                                 * family (tied to pParse->db) but is
                                 * released here through the generic,
                                 * connection-unaware sqlite3_free() */
        }
    }
    return p1;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    sqlite3 db = { 0 };
    Parse parse = { &db };

    SrcList *p1 = (SrcList *)sqlite3DbMallocRawNN(&db, sizeof(SrcList));
    p1->nSrc = 1;
    p1->a[0].name = "t1";

    SrcList *p2 = (SrcList *)sqlite3DbMallocRawNN(&db, sizeof(SrcList));
    p2->nSrc = 1;
    p2->a[0].name = "t2";

    SrcList *merged = sqlite3SrcListAppendList(&parse, p1, p2);
    printf("merged nSrc=%d, db lookaside_used=%d\n",
           merged->nSrc, db.lookaside_used);

    sqlite3DbFree(&db, merged);
    return 0;
}
