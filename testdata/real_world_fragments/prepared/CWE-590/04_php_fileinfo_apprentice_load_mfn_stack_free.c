/*
 * Repo: php/php-src
 * Commit: a72cd07f2983dc43a6bb35209dc4687852e53c09
 * CVE: CVE-2014-9426
 * Original file: ext/fileinfo/libmagic/apprentice.c
 * Original function: apprentice_load()
 *
 * Bug: apprentice_load() contains two different local variables both
 * named `mfn` in different lexical scopes within the same function.
 * Earlier in the function (a different scope), `mfn` is a heap string
 * from estrdup() and is correctly efree()'d. Later in the function, in
 * the block that scans a magic-file directory, a *different*, inner
 * `mfn` is declared as a fixed-size STACK array
 * ("char mfn[MAXPATHLEN];") used to build each candidate file's path.
 * On an erealloc() out-of-memory error path while growing the
 * directory-entries array, the code called "efree(mfn);" -- but in this
 * scope `mfn` is that stack array, not a heap allocation. efree() on a
 * stack address is an invalid free reachable whenever the OOM path is
 * hit while enumerating a magic-file directory.
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define MAXPATHLEN 260

static void efree_stub(void *p) { free(p); } /* models PHP's efree() */
static void *erealloc_stub(void *p, size_t n) { (void)p; (void)n; return NULL; } /* simulate OOM */
static void file_oomem_stub(void) { /* records the OOM error */ }
static void closedir_stub(void) { }

/* real code: ext/fileinfo/libmagic/apprentice.c, apprentice_load()
   (the directory-scanning block, containing its own local `mfn`) */
static int apprentice_load_scan_dir(const char *dirpath, const char *entry_name,
                                     char ***filearr_p, int *files_p)
{
    char mfn[MAXPATHLEN]; /* STACK array -- shadows an unrelated, heap
                              `mfn` declared earlier in the real
                              function's outer scope */
    int mflen;
    char **filearr = *filearr_p;
    int files = *files_p;
    size_t mlen;

    mflen = snprintf(mfn, sizeof(mfn), "%s/%s", dirpath, entry_name);
    if(mflen < 0)
        return -1;

    mlen = (files + 1) * sizeof(char *);
    /* --- BEFORE (vulnerable) snippet begins --- */
    if((filearr = (char **)erealloc_stub(filearr, mlen)) == NULL) {
        file_oomem_stub();
        efree_stub(mfn);
        /* BUG: mfn here is the stack array declared above, not a heap
           allocation -- efree() on it is an invalid free of non-heap
           memory */
        closedir_stub();
        return -1;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    *filearr_p = filearr;
    *files_p = files;
    return 0;
}

void simulate_apprentice_load_oom_during_dir_scan(void)
{
    char **filearr = NULL;
    int files = 0;
    apprentice_load_scan_dir("/etc/magic.d", "custom.magic", &filearr, &files);
}
