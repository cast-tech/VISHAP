/*
 * Repo: wireshark/wireshark
 * Commit: 692f9bed05348166986b5219faefad43ccac522a ("RELOAD Framing:
 *   Call the matching wmem_free scope")
 * CVE: none (Wireshark issue #20116; fixup of 636ab9da8be8c6f653c8bac563e6506c16414a7c)
 * Original file: epan/dissectors/packet-reload-framing.c
 * Original function: dissect_reload_framing_message()
 * Bug: Wireshark dissectors allocate scratch/keyed memory through the
 *   `wmem` memory-manager abstraction (`wmem_alloc(wmem_file_scope(),
 *   ...)`, `wmem_new()`, etc.), which pools and tracks allocations by
 *   lifetime scope (per-packet, per-file/capture, ...) and must be
 *   released via the matching `wmem_free(scope, ptr)` -- NOT via
 *   GLib's `g_free()` directly, even though `wmem`'s default allocator
 *   is itself backed by GLib under the hood; bypassing `wmem_free()`
 *   skips the pool's own bookkeeping for that allocation. The RELOAD
 *   framing dissector built a tree-lookup key's address component with
 *   `transaction_id_key[2].key = wmem_alloc(wmem_file_scope(), ...)`,
 *   then released it directly with
 *   `g_free(transaction_id_key[2].key);` -- a mismatched
 *   allocator/deallocator pairing between `wmem`'s pool and GLib's raw
 *   allocator. Fixed by releasing it with
 *   `wmem_free(wmem_file_scope(), transaction_id_key[2].key)` instead.
 * Fragment note: `wmem_alloc()`/`wmem_free()` modeled as a minimal
 *   pool that tracks live allocations, so that freeing a pool pointer
 *   via plain `g_free()` is visibly wrong (it never clears the pool's
 *   own bookkeeping for that block) -- mirroring the real bug's effect
 *   of leaving wmem's per-scope allocation tracking inconsistent.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POOL_CAP 16

/* Minimal stand-in for a wmem pool (e.g. wmem_file_scope()): tracks
   which pointers it owns so double-releasing or foreign-freeing one of
   its blocks can be seen to leave the pool's bookkeeping wrong. */
typedef struct {
    void *live[POOL_CAP];
    int count;
} wmem_pool_t;

static wmem_pool_t file_scope_pool = { .count = 0 };

static void *wmem_alloc(wmem_pool_t *pool, size_t size)
{
    void *p = malloc(size);
    if (pool->count < POOL_CAP)
        pool->live[pool->count++] = p;
    return p;
}

/* Correct release: must go through the OWNING pool. */
static void wmem_free(wmem_pool_t *pool, void *p)
{
    for (int i = 0; i < pool->count; i++) {
        if (pool->live[i] == p) {
            pool->live[i] = pool->live[--pool->count];
            break;
        }
    }
    free(p);
}

/* Stand-in for GLib's g_free(): a plain, pool-unaware free(). */
static void g_free(void *p) { free(p); }

/*
 * Models dissect_reload_framing_message()'s address-key lifecycle.
 */
static void handle_transaction_key(const unsigned char *addr_data,
                                    size_t addr_len)
{
    uint32_t *key = (uint32_t *) wmem_alloc(&file_scope_pool, addr_len);
    memcpy(key, addr_data, addr_len);

    /* ... wmem_tree_lookup32_array()/wmem_tree_insert32_array() use
       `key` as part of a lookup key ... */

    /* --- BEFORE (vulnerable) snippet begins --- */
    g_free(key); /* frees the block's memory, but never removes it from
                    file_scope_pool's own bookkeeping -- the pool now
                    believes it still owns and will later manage a
                    pointer that has actually been released outside of
                    it (mismatched allocator/deallocator routines) */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    unsigned char addr[4] = { 192, 0, 2, 1 };
    handle_transaction_key(addr, sizeof(addr));

    printf("file_scope_pool still tracks %d live block(s) after a "
           "g_free()'d allocation\n", file_scope_pool.count);
    return 0;
}
