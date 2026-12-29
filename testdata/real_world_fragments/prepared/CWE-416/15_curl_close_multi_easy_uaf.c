/*
 * Repo: curl/curl
 * Commit: 81d135d67155c5295b1033679c606165d4e28f3f
 * CVE: CVE-2018-16840
 * Original file: lib/url.c (Curl_close()) and lib/easy.c (curl_easy_upkeep(),
 * curl_easy_perform())
 *
 * Bug: curl versions 7.59.0 through 7.61.1. When closing/cleaning up an
 * 'easy' handle, Curl_close() frees the internal multi handle that
 * curl_easy_perform() had created for its own private use
 * (data->multi_easy) via curl_multi_cleanup(), but never NULLs the
 * data->multi_easy pointer afterward (real code:
 * "if(data->multi_easy) curl_multi_cleanup(data->multi_easy);" with no
 * following assignment). Real code elsewhere in the same file
 * (lib/easy.c) reads data->multi_easy again on later calls -- e.g.
 * curl_easy_upkeep() does
 * "if(data->multi_easy) { return Curl_upkeep(&data->multi_easy->conn_cache,
 * data); }" -- so if the handle's memory is reused/misused after close,
 * or the check races with the freed struct, the stale non-NULL pointer is
 * dereferenced, i.e. a heap use-after-free. The fix (this commit) sets
 * data->multi_easy = NULL immediately after curl_multi_cleanup().
 */
#include <stdlib.h>

struct conn_cache { int num_conn; };
struct multi_handle {
    struct conn_cache conn_cache;
};

struct Curl_easy {
    struct multi_handle *multi;       /* multi handle this easy belongs to, if any */
    struct multi_handle *multi_easy;  /* multi handle owned/created by curl_easy_perform() */
};

static void curl_multi_remove_handle_stub(struct multi_handle *m, struct Curl_easy *d) { (void)m; (void)d; }
static void curl_multi_cleanup_stub(struct multi_handle *m) { free(m); }
static int Curl_upkeep_stub(struct conn_cache *cc) { return cc->num_conn; }

/* real code: lib/url.c, Curl_close() */
void Curl_close(struct Curl_easy *data)
{
    if(data->multi)
        curl_multi_remove_handle_stub(data->multi, data);

    /* --- BEFORE (vulnerable) snippet begins --- */
    if(data->multi_easy)
        /* when curl_easy_perform() is used, it creates its own multi handle to
           use and this is the one */
        curl_multi_cleanup_stub(data->multi_easy);
        /* BUG: data->multi_easy is not set to NULL here, unlike data->multi
           above which is cleared by curl_multi_remove_handle() */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

/* real code: lib/easy.c, curl_easy_upkeep() -- called by an application on
   a handle that may have already been through Curl_close()'s multi_easy
   cleanup path (e.g. after a failed reuse or an application bug that
   passes a stale handle back in) */
int curl_easy_upkeep(struct Curl_easy *data)
{
    if(data->multi_easy) {
        /* UAF: multi_easy may have already been freed by Curl_close()
           above without being NULLed */
        return Curl_upkeep_stub(&data->multi_easy->conn_cache);
    }
    return 0;
}
