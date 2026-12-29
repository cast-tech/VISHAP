/*
 * Repo: redis/redis
 * Commit: 438cfed70a203c8b708e6df200d1ad82c87f2901 ("Replace wrongly
 *   free with zfree in redis-cli (#13560)")
 * CVE: none (redis-cli issue #13258, "Incorrect use of free instead of
 *   zfree")
 * Original file: src/redis-cli.c
 * Original function: evalMode()
 * Bug: Redis (including its bundled `redis-cli` tool) routes almost
 *   all of its own heap allocations through the `zmalloc`/`zfree`
 *   wrapper family instead of calling libc `malloc`/`free` directly --
 *   `zmalloc` prepends a small header (used for memory-usage
 *   accounting) before the pointer it returns, so `zfree` must be used
 *   to correctly step back over that header; calling libc `free()`
 *   directly on a `zmalloc`-returned pointer frees the wrong address
 *   and corrupts the heap. `evalMode()` builds an argv array with
 *   `argv2 = zmalloc(sizeof(sds) * (argc + 3));` for a `--eval`
 *   invocation, but released it at the end of the function with plain
 *   `free(argv2);` instead of `zfree(argv2);`. Fixed by changing the
 *   release call to `zfree(argv2)`, matching how it was allocated.
 * Fragment note: `zmalloc`/`zfree` modeled with a header-prefixed
 *   allocation exactly as Redis's real implementation works, so the
 *   consequence of calling `free()` on the (offset) pointer returned by
 *   `zmalloc()` is concrete: it frees the wrong address entirely.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Simplified stand-in for Redis's zmalloc.c: prepends a size_t header
   before the pointer handed back to the caller, exactly like the real
   zmalloc()/zfree() pair. */
static void *zmalloc(size_t size)
{
    void *block = malloc(sizeof(size_t) + size);
    if (!block)
        return NULL;
    *(size_t *) block = size;
    return (char *) block + sizeof(size_t);
}

static void zfree(void *ptr)
{
    if (!ptr)
        return;
    void *block = (char *) ptr - sizeof(size_t); /* step back over the
                                                      header zmalloc()
                                                      added */
    free(block);
}

typedef char *sds;
static sds sdsnew(const char *s) { return strdup(s); }
static void sdsfree(sds s) { free(s); }

/* Models evalMode()'s argv2 lifecycle for a --eval invocation. */
static void evalMode(int argc, char **argv)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    char **argv2 = zmalloc(sizeof(sds) * (size_t) (argc + 3));
    argv2[0] = sdsnew("EVAL");
    for (int j = 0; j < argc; j++)
        argv2[j + 1] = sdsnew(argv[j]);

    /* ... issueCommand(argc + 1, argv2); ... */

    for (int j = 0; j < argc + 1; j++)
        sdsfree(argv2[j]);
    free(argv2); /* libc free() on a zmalloc()-returned (header-offset)
                    pointer: frees the wrong address, corrupting the
                    heap -- must be zfree(argv2) */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    char *argv[2] = { "return", "1" };
    evalMode(2, argv);
    printf("done\n");
    return 0;
}
