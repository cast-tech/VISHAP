/*
 * Repo: php-src
 * Commit: 3163ac7038c0be38f63c7e4274b336faf6d7fbad
 * CVE: none (GH-22899)
 * Original file: ext/curl/interface.c
 * Original function: curl_clone_obj()
 *
 * Bug: init_curl_handle() allocates auxiliary state on the *clone* object
 * before curl_easy_duphandle() is attempted. If curl_easy_duphandle()
 * fails, the function returns the half-built clone early. curl_free_obj()
 * (invoked when that clone object is later destroyed) only frees the
 * init_curl_handle() state when `ch->cp` is set -- which it never is on
 * this failure path -- so the state allocated by the early
 * init_curl_handle() call is never freed.
 */
#include <stdlib.h>

typedef struct php_curl {
    void *cp;          /* underlying CURL easy handle, NULL until duphandle succeeds */
    void *extra_state; /* state allocated by init_curl_handle() */
} php_curl;

static void init_curl_handle(php_curl *ch)
{
    ch->extra_state = malloc(64); /* only freed by curl_free_obj() when ch->cp != NULL */
}

static void *curl_easy_duphandle(void *cp) { (void)cp; return NULL; /* simulate failure */ }

typedef struct { php_curl *ch; } zend_object_curl;
static zend_object_curl *curl_create_object(void)
{
    zend_object_curl *o = malloc(sizeof(*o));
    o->ch = malloc(sizeof(php_curl));
    o->ch->cp = NULL;
    o->ch->extra_state = NULL;
    return o;
}
static php_curl *curl_from_obj(zend_object_curl *o) { return o->ch; }
static void _php_setup_easy_copy_handlers(php_curl *dst, php_curl *src) { (void)dst; (void)src; }

zend_object_curl *curl_clone_obj(zend_object_curl *object)
{
    php_curl *ch, *clone_ch;
    void *cp;
    zend_object_curl *clone_object;

    /* --- BEFORE (vulnerable) snippet begins --- */
    clone_object = curl_create_object();
    clone_ch = curl_from_obj(clone_object);
    init_curl_handle(clone_ch);      /* allocates clone_ch->extra_state up front */

    ch = curl_from_obj(object);
    cp = curl_easy_duphandle(ch->cp);
    if (!cp) {
        return clone_object;         /* leaks clone_ch->extra_state: cp==NULL so
                                         curl_free_obj() never frees it */
    }

    clone_ch->cp = cp;
    _php_setup_easy_copy_handlers(clone_ch, ch);
    return clone_object;
    /* --- BEFORE (vulnerable) snippet ends --- */
}
