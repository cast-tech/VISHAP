/* LD_PRELOAD shim: counts outstanding (unfreed) heap allocations at process exit.
 * Avoids ptrace-based leak checkers (e.g. LeakSanitizer), which can hang or silently
 * no-op under restricted/sandboxed environments - this only uses standard dynamic
 * linker interposition, no special capabilities required. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>

static void *(*real_malloc)(size_t) = NULL;
static void (*real_free)(void *) = NULL;
static long outstanding = 0;

static void init(void) {
    if (!real_malloc) real_malloc = dlsym(RTLD_NEXT, "malloc");
    if (!real_free) real_free = dlsym(RTLD_NEXT, "free");
}

void *malloc(size_t size) {
    init();
    outstanding++;
    return real_malloc(size);
}

void free(void *ptr) {
    init();
    if (ptr) outstanding--;
    real_free(ptr);
}

__attribute__((destructor)) static void report(void) {
    fprintf(stderr, "VISHAP_MALLOC_COUNTER outstanding=%ld\n", outstanding);
}
