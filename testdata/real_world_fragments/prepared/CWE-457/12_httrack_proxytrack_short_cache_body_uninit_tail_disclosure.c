/*
 * Repo: xroche/httrack
 * Commit: 6a84bc6604b328587864e7dd0c5973198b4c3a23 ("ProxyTrack ships
 * the uninitialised tail of a buffer its cache body was too short to
 * fill (#1521)")
 * CVE: none (found and fixed proactively; reproduced under
 * MALLOC_PERTURB_ to make the leaked bytes visible)
 * Original files: src/proxy/store.c (PT_ReadCache__New_u(),
 * PT_ReadCache__Old_u()), src/proxy/proxytrack.c
 * (proxytrack_process_HTTP())
 *
 * Bug: ProxyTrack's cache reader sizes a cache entry's body buffer
 * from that entry's DECLARED size (an "X-Size" field read from the
 * cache index) with `r->adr = malloc(r->size + 1)`, then fills it by
 * reading that many bytes from the file the entry names with
 * `hts_fread_exact(r->adr, r->size, fp)`. When the on-disk file is
 * actually shorter than the declared size, the read fails and the
 * code marks the entry's status invalid -- but it never frees or
 * clears `r->adr`, and it still writes the harmless-looking
 * NUL-terminator at `r->adr[r->size]`. The already-allocated buffer,
 * left with only its first few bytes genuinely filled, is not
 * discarded. Both consumers of a cache entry -- the HTTP response
 * path in proxytrack_process_HTTP() and the ARC/log writer -- decide
 * how many bytes of the body to emit purely from `element->size` (the
 * declared size), with no reference to how many bytes were actually
 * read, so they ship the buffer's uninitialized tail -- whatever the
 * heap allocator last left there -- straight to the network client
 * and/or into the archive being written to disk. An attacker who
 * controls both the declared size and the body's backing file for a
 * cache entry (e.g. a shared cache, or a downloaded/replayed mirror
 * fed to ProxyTrack) can choose exactly how many bytes of unrelated
 * heap memory -- potentially other clients' request data, cached page
 * content, or internal pointers -- get disclosed; the maintainer's own
 * repro leaked 4078 bytes from a declared 4096-byte size backed by an
 * 18-byte file. Fixed by freeing (and NULLing) the body on a failed
 * read, matching what a sibling code path already did.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STATUSCODE_OK      0
#define STATUSCODE_INVALID 1

typedef struct {
    char *adr;         /* body buffer, or NULL if none */
    size_t size;        /* DECLARED size, from the cache index */
    int statuscode;
} PT_Element_s, *PT_Element;

/* Stand-in for hts_fread_exact(): returns nonzero (success) only if it
 * reads exactly `n` bytes; on a short file it reads what is available
 * and reports failure, leaving the rest of `buf` untouched -- exactly
 * like the real helper. */
static int hts_fread_exact(char *buf, size_t n, FILE *fp)
{
    size_t got = fread(buf, 1, n, fp);
    return got == n;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static PT_Element PT_ReadCache_body(size_t declared_size, FILE *fp)
{
    PT_Element r = (PT_Element)malloc(sizeof(*r));
    if (r == NULL)
        return NULL;

    r->size = declared_size;
    r->statuscode = STATUSCODE_OK;
    r->adr = (char *)malloc(r->size + 1); /* NOT zero-initialized */
    if (r->adr != NULL) {
        if (r->size > 0 && !hts_fread_exact(r->adr, r->size, fp)) {
            /* BUG: short/failed read -- r->adr keeps whatever bytes
             * were actually read, followed by uninitialized heap
             * memory for the rest, and is neither freed nor cleared */
            r->statuscode = STATUSCODE_INVALID;
        }
        r->adr[r->size] = '\0';
    }
    return r;
}

/* Simplified stand-in for proxytrack_process_HTTP()'s reply path: it
 * emits `element->size` bytes of the body whatever the status code
 * says, because dataSize is derived purely from the declared size. */
static void proxytrack_send_body(PT_Element element, FILE *client_out)
{
    size_t dataSize = (element != NULL && element->adr != NULL)
                       ? element->size : 0;

    fwrite(element->adr, 1, dataSize, client_out); /* CWE-457/CWE-200:
                                                     * ships the
                                                     * uninitialized
                                                     * tail on a
                                                     * short-read entry */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A cache entry declares an X-Size of 64 bytes but the file it
     * names on disk actually holds only 4 bytes. */
    FILE *fp = tmpfile();
    fwrite("ABCD", 1, 4, fp);
    rewind(fp);

    PT_Element element = PT_ReadCache_body(64, fp);
    fclose(fp);

    FILE *client_out = tmpfile();
    proxytrack_send_body(element, client_out); /* leaks 60 bytes of
                                                 * uninitialized heap */

    printf("status=%d\n", element->statuscode);
    fclose(client_out);
    free(element->adr);
    free(element);
    return 0;
}
