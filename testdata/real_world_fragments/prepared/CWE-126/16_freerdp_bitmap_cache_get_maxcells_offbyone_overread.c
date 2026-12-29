/*
 * Repo: FreeRDP/FreeRDP
 * Commit: 0b6b92a25a4c8931c8ee6cd944b177238c8bf94e
 *   ("Fixed CVE-2020-11525: Out of bounds read in bitmap_cache_new")
 * CVE: CVE-2020-11525
 * Original file: libfreerdp/cache/bitmap.c
 * Original function: bitmap_cache_get()
 *
 * Bug: bitmap_cache_get() looks up a previously-cached bitmap by a
 * server-supplied cache "cell" id and index. `bitmapCache->cells` is a
 * heap array allocated with exactly `maxCells` elements. The bounds
 * check on the attacker/server-controlled `id` used an off-by-one
 * comparison:
 *
 *     if (id > bitmapCache->maxCells) {
 *         WLog_ERR(TAG, "get invalid bitmap cell id: %u", id);
 *         return NULL;
 *     }
 *     ...
 *     bitmap = bitmapCache->cells[id].entries[index];
 *
 * `id == maxCells` passes this check (`maxCells > maxCells` is false),
 * but `cells` only has valid indices `0 .. maxCells - 1` -- so
 * `cells[maxCells]` reads one element past the end of the heap
 * allocation. A malicious/compromised RDP server can send a
 * TS_CACHE_BITMAP_V3 (or equivalent) PDU whose cache id equals the
 * client-negotiated `maxCells`, driving this exact out-of-bounds read
 * from `bitmap_cache_get()`. Fixed by changing the comparison to
 * `id >= bitmapCache->maxCells`.
 */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef uint32_t UINT32;

typedef struct {
    UINT32 number;
    void **entries;
} rdpBitmapCell;

typedef struct {
    UINT32 maxCells;
    rdpBitmapCell *cells;
} rdpBitmapCache;

/* --- BEFORE (vulnerable) snippet begins: bitmap.c:bitmap_cache_get() --- */
static void *
bitmap_cache_get(rdpBitmapCache *bitmapCache, UINT32 id, UINT32 index)
{
    /* CWE-126: off-by-one bound check -- id == maxCells passes this
     * test but cells[] only has valid indices 0..maxCells-1. */
    if (id > bitmapCache->maxCells)
        return NULL;

    if (index > bitmapCache->cells[id].number)
        return NULL;

    return bitmapCache->cells[id].entries[index];
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    rdpBitmapCache cache;
    UINT32 max_cells = 4;

    cache.maxCells = max_cells;
    /* Exact-size heap allocation: valid cell indices are 0..3. */
    cache.cells = calloc(max_cells, sizeof(rdpBitmapCell));
    for (UINT32 i = 0; i < max_cells; i++) {
        cache.cells[i].number = 0;
        cache.cells[i].entries = calloc(1, sizeof(void *));
    }

    /* A malicious server names cache id == maxCells -- accepted by the
     * off-by-one check, but one cell past the end of the allocation. */
    void *bmp = bitmap_cache_get(&cache, max_cells, 0);

    for (UINT32 i = 0; i < max_cells; i++)
        free(cache.cells[i].entries);
    free(cache.cells);

    return bmp != NULL;
}
