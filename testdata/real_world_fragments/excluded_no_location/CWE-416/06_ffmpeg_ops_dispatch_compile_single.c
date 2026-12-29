/*
 * Source: FFmpeg
 * Commit: 716d2a47c565ed41aa18aa59ed38d7e90ce34ccc
 * CVE: none
 * Original file: libswscale/ops_dispatch.c (BEFORE / vulnerable
 * compile_single())
 *
 * Bug: `comp` is a pointer into a heap block `p` that is freed earlier in
 * the function. After the free, the code still reads comp->backend->flags
 * to set (*output)->backend, dereferencing the now-freed comp.
 *
 * NOTE: the original function is longer (compiles a list of ops before
 * reaching this tail); this fragment reconstructs a minimal but faithful
 * skeleton -- allocate p, alias comp into it, free p, then dereference
 * comp -- preserving the exact free-via-alias-then-use shape of the real
 * bug in a single function.
 */
#include <stdlib.h>

typedef struct SwsOpBackend {
    int flags;
} SwsOpBackend;

typedef struct SwsOpCompiled {
    SwsOpBackend *backend;
} SwsOpCompiled;

typedef struct SwsOpEntry {
    SwsOpCompiled comp_data;
} SwsOpEntry;

typedef struct SwsOpLink SwsOpLink;

typedef struct SwsOpOutput {
    int backend;
} SwsOpOutput;

void ff_sws_pass_link_output(SwsOpOutput *output, SwsOpLink *link);

int compile_single(SwsOpOutput **output, SwsOpLink *link)
{
    int ret = 0;
    SwsOpEntry *p = malloc(sizeof(*p));
    SwsOpCompiled *comp = &p->comp_data; /* comp points into p */

    /* ... compile ops into *p / *comp ... */

    free(p); /* p (and everything comp points into) is freed here */

    if (ret >= 0) {
        (*output)->backend = comp->backend->flags; /* UAF: comp aliases freed p */
        ff_sws_pass_link_output(*output, link);
    }
    return ret;
}
