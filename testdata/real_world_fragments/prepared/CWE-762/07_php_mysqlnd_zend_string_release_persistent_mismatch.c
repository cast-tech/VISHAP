/*
 * Repo: php/php-src
 * Commit: 6e871075758de4016e72913fbcef226ab6ea7ef1
 *   ("ext/mysqlnd: Fix persistent free of non-persistent connect_attr
 *   key.")
 * CVE: none (GH-21931; found via assertion failure in debug builds)
 * Original file: ext/mysqlnd/mysqlnd_connection.c
 * Original function: MYSQLND_METHOD(mysqlnd_conn_data,
 *   set_client_option_2d)()
 * Bug: Zend engine strings (`zend_string`) can be allocated either
 *   "persistently" (backed by the process's ordinary `malloc`/`free`,
 *   so they survive a request) or "non-persistently" (backed by
 *   PHP's per-request `emalloc`/`efree` arena) -- the same struct type
 *   either way, but the two families are NOT interchangeable: a
 *   non-persistent string must be released via the non-persistent
 *   path, and vice versa. Building the temporary `connect_attr` hash
 *   key, this code correctly allocated `str` using
 *   `zend_string_init(key, strlen(key), conn->persistent)` -- so `str`
 *   could be either family depending on the connection -- but then
 *   ALWAYS released it with
 *   `zend_string_release_ex(str, 1);` (hardcoded persistent=1). On a
 *   non-persistent connection (`conn->persistent == 0`), this releases
 *   an `emalloc`-backed string through the persistent (`free()`-based)
 *   release path -- a mismatched-allocator free, tripping the
 *   `IS_STR_PERSISTENT` assertion in debug builds and corrupting heap
 *   allocator state in release builds. Reachable by retrying
 *   `mysqli_real_connect()` on a handle whose first connection attempt
 *   failed. Fixed by releasing with `zend_string_release_ex(str,
 *   conn->persistent)`, matching the family it was actually allocated
 *   with.
 * Fragment note: `zend_string_init()`/`zend_string_release_ex()`
 *   stubbed to route to plain `malloc`/`free()` vs a separate
 *   request-arena `emalloc`/`efree()` pair, modeling the two
 *   allocator families exactly as PHP's Zend engine keeps them
 *   distinct.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *val;
    int persistent; /* 1 = malloc/free-backed, 0 = emalloc/efree-backed */
} zend_string;

/* --- request-local (non-persistent) arena, stands in for PHP's emalloc
   arena --- */
static void *emalloc(size_t n) { return malloc(n); }
static void efree(void *p) { free(p); } /* in real PHP this is a
                                            SEPARATE allocator from
                                            libc malloc/free */

static zend_string *zend_string_init(const char *s, size_t len, int persistent)
{
    zend_string *zs = persistent ? malloc(sizeof(*zs)) : emalloc(sizeof(*zs));
    zs->val = persistent ? malloc(len + 1) : emalloc(len + 1);
    memcpy(zs->val, s, len + 1);
    zs->persistent = persistent;
    return zs;
}

/* Correct release: must match the family `zs` was allocated with. */
static void zend_string_release_ex(zend_string *zs, int persistent)
{
    if (persistent) {
        free(zs->val);
        free(zs);
    } else {
        efree(zs->val);
        efree(zs);
    }
}

typedef struct {
    int persistent;
} mysqlnd_conn_data;

/*
 * Models set_client_option_2d()'s temporary hash-key lifecycle.
 */
static void set_client_option_2d(mysqlnd_conn_data *conn, const char *key)
{
    zend_string *str = zend_string_init(key, strlen(key), conn->persistent);

    /* ... zend_hash_update(conn->options->connect_attr, str, &attrz);
       (does not retain `str`; caller must release it) ... */

    /* --- BEFORE (vulnerable) snippet begins --- */
    zend_string_release_ex(str, 1); /* hardcoded persistent=1, even when
                                        `str` was allocated with
                                        conn->persistent == 0 */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* Non-persistent connection: connect_attr key was allocated via the
       emalloc-backed (non-persistent) path but will be released via
       the malloc/free (persistent) path -- mismatched allocator
       families. */
    mysqlnd_conn_data conn = { .persistent = 0 };
    set_client_option_2d(&conn, "_client_name");

    printf("done\n");
    return 0;
}
