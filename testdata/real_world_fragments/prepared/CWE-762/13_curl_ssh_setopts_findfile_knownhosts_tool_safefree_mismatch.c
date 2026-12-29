/*
 * Repo: curl/curl
 * Commit: 9fcc7e4c43cea795f343e3308278a9dba61431d2 ("tool: fix two more
 *   allocator mismatches")
 * CVE: none (curl issue/PR #21150, follow-up to b71973c115)
 * Original files: src/config2setopts.c (ssh_setopts(), the allocation
 *   site that stores the mismatched pointer), src/tool_cfgable.c
 *   (config_free(), the mismatched-family free site)
 *
 * Bug: this is a SECOND, distinct allocator-family mismatch fixed by
 * the same commit as the (separately catalogued) ech_config bug --
 * different function, different file, different specific pointer.
 * `ssh_setopts()` resolves the default known_hosts path via
 * `findfile()`, which is documented to return memory that "must be
 * freed with curl_free()" (it's built from `curl_getenv()` /
 * `curl_maprintf()` internally -- libcurl's own allocator family):
 *
 *     char *known = config->knownhosts;
 *     if (!known)
 *         known = findfile(".ssh/known_hosts", FALSE);   -- curl_free-family
 *     if (known) {
 *         result = my_setopt_str(curl, CURLOPT_SSH_KNOWNHOSTS, known);
 *         if (result) {
 *             config->knownhosts = NULL;
 *             curl_free(known);           -- correct here: matches findfile()
 *             return result;
 *         }
 *         config->knownhosts = known;      -- BUG: stashed for later reuse
 *     }
 *
 * On the SUCCESS path, the curl_free-family pointer from `findfile()`
 * is stored straight into `config->knownhosts`, a field of the tool's
 * own `OperationConfig` struct. Every other pointer field of that
 * struct is uniformly released at teardown via `tool_safefree()`,
 * which expands to `curlx_free()` -- the TOOL's own, separate
 * allocator family:
 *
 *     tool_safefree(config->knownhosts);   -- src/tool_cfgable.c, config_free()
 *
 * So a libcurl-family allocation ends up being released by the tool's
 * allocator family purely because it was cached in a struct field that
 * teardown code treats uniformly -- exactly CWE-762 (mismatched
 * allocation/deallocation functions), and one step removed from the
 * allocation site, since the free happens much later, at config
 * teardown, not where `known` was obtained. The fix duplicates
 * `findfile()`'s result into a genuine tool-family allocation
 * (`curlx_strdup()`) before storing it, and releases the original
 * curl_free-family buffer immediately with `curl_free()`.
 *
 * Fragment note: as in the sibling ech_config fragment, `curl_free()`
 * / `findfile()` are modeled as libcurl's allocator family and
 * `curlx_free()` / `tool_safefree()` as the tool's own, separate
 * family (here: two distinct tracked arenas), since on most stock
 * builds both ultimately wrap the platform malloc/free and would not
 * by themselves fault under a generic sanitizer -- the point of the
 * bug is the two are not interchangeable per each library's own
 * documented contract (and are NOT interchangeable at all when
 * libcurl is loaded as a shared library with its own allocator
 * hooks via `curl_global_init_mem()`, which is the scenario this
 * class of bug actually crashes under in the field).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRACK_CAP 8

/* --- libcurl's allocator family (what findfile()/curl_free() belong to) --- */
typedef struct { void *live[TRACK_CAP]; int count; } arena_t;
static arena_t libcurl_arena = { .count = 0 };
static arena_t tool_arena    = { .count = 0 };

static void *arena_alloc(arena_t *a, size_t n)
{
    void *p = malloc(n);
    if (p && a->count < TRACK_CAP)
        a->live[a->count++] = p;
    return p;
}

static void arena_free(arena_t *a, void *p)
{
    for (int i = 0; i < a->count; i++) {
        if (a->live[i] == p) {
            a->live[i] = a->live[--a->count];
            free(p);
            return;
        }
    }
    /* Not found in this arena's bookkeeping: releasing a pointer this
     * arena never tracked. On a stock build both arenas happen to
     * wrap the same malloc/free, so this just silently corrupts the
     * OTHER arena's live-block count (as demonstrated in main()) --
     * on a build where libcurl owns a genuinely separate heap
     * (curl_global_init_mem()), this is where it would crash. */
    free(p);
}

static char *curl_free_family_strdup(const char *s)   /* stands in for findfile() */
{
    size_t n = strlen(s) + 1;
    char *p = arena_alloc(&libcurl_arena, n);
    if (p) memcpy(p, s, n);
    return p;
}
static void curl_free(void *p) { arena_free(&libcurl_arena, p); }

static char *curlx_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = arena_alloc(&tool_arena, n);
    if (p) memcpy(p, s, n);
    return p;
}
static void tool_safefree(void *p) { arena_free(&tool_arena, p); }

typedef struct {
    char *knownhosts;
} OperationConfig;

/* --- BEFORE (vulnerable) snippet begins: src/config2setopts.c, ssh_setopts() --- */
static int
ssh_setopts(OperationConfig *config)
{
    char *known = config->knownhosts;
    if (!known)
        known = curl_free_family_strdup(".ssh/known_hosts"); /* models findfile():
                                                                  curl_free-family */
    if (known) {
        int result = 0; /* models my_setopt_str() succeeding */
        if (result) {
            config->knownhosts = NULL;
            curl_free(known);
            return result;
        }
        /* store it in global to avoid repeated checks */
        config->knownhosts = known; /* CWE-762: a curl_free-family pointer
                                        is cached in a field that teardown
                                        will release with tool_safefree() */
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* --- BEFORE (vulnerable) snippet begins: src/tool_cfgable.c, config_free() --- */
static void
config_free(OperationConfig *config)
{
    tool_safefree(config->knownhosts); /* TOOL-family free of a
                                           libcurl-family allocation */
    config->knownhosts = NULL;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    OperationConfig config = { 0 };

    ssh_setopts(&config);
    printf("libcurl_arena live=%d tool_arena live=%d after ssh_setopts()\n",
           libcurl_arena.count, tool_arena.count);

    config_free(&config); /* releases config.knownhosts via the WRONG family */

    printf("libcurl_arena live=%d tool_arena live=%d after config_free() -- "
           "the block was tracked by libcurl_arena but released through "
           "tool_safefree()/tool_arena's bookkeeping\n",
           libcurl_arena.count, tool_arena.count);

    return 0;
}
