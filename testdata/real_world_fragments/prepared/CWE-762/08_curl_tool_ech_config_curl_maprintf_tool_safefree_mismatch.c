/*
 * Repo: curl/curl
 * Commit: 9fcc7e4c43cea795f343e3308278a9dba61431d2 ("tool: fix two more
 *   allocator mismatches")
 * CVE: none (curl issue/PR #21150, follow-up to b71973c115)
 * Original files: src/tool_getparam.c (parse_ech(), allocation site),
 *   src/tool_cfgable.c (config_free(), the mismatched free site)
 * Bug: libcurl and the curl command-line tool intentionally keep
 *   SEPARATE allocator families: memory returned by a libcurl API
 *   function (such as `curl_maprintf()`, an sprintf-that-allocates)
 *   must be released with `curl_free()`, while memory allocated by the
 *   tool's own helpers (`curlx_strdup()`, etc.) must be released with
 *   `curlx_free()`/the tool's `tool_safefree()` wrapper. These two
 *   families can legitimately be backed by different heaps (e.g. when
 *   libcurl is loaded as a separate shared library, or configured with
 *   custom `curl_global_init()` allocator callbacks), so crossing them
 *   is a real, not just stylistic, bug. `parse_ech()` stored the result
 *   of `curl_maprintf("ecl:%s", tmpcfg)` -- a libcurl-family allocation
 *   -- directly into `config->ech_config`, but the config-teardown path
 *   released it with `tool_safefree()` -- the TOOL's allocator family,
 *   not libcurl's. Fixed by copying the libcurl-allocated string into a
 *   tool-family allocation (`curlx_strdup()`) and freeing the
 *   intermediate libcurl-family buffer with `curl_free()`, so
 *   `config->ech_config` is consistently tool-family for its eventual
 *   `tool_safefree()`.
 * Fragment note: `curl_maprintf()`/`curl_free()` modeled as libcurl's
 *   allocator family (here: a distinct "libcurl arena" for
 *   illustration); `curlx_strdup()`/`tool_safefree()` modeled as the
 *   tool's own, separate family.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- libcurl's allocator family --- */
static char *curl_maprintf(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return strdup(buf); /* stands in for libcurl's own allocator */
}
static void curl_free(void *p) { free(p); } /* libcurl-family free */

/* --- the curl tool's own, separate allocator family --- */
static char *curlx_strdup(const char *s) { return strdup(s); } /* tool arena */
static void tool_safefree(void *p) { free(p); } /* tool-family free */

typedef struct {
    char *ech_config;
} OperationConfig;

/* Models parse_ech()'s handling of the ECH config string. */
static int parse_ech(OperationConfig *config, const char *tmpcfg)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    config->ech_config = curl_maprintf("ecl:%s", tmpcfg); /* libcurl-family
                                                               allocation */
    if (!config->ech_config)
        return -1;
    /* --- BEFORE (vulnerable) snippet ends --- */
    return 0;
}

/* Models config_free()'s teardown of OperationConfig. */
static void config_free(OperationConfig *config)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    tool_safefree(config->ech_config); /* TOOL-family free of a
                                           libcurl-family allocation --
                                           mismatched allocator/
                                           deallocator routines */
    /* --- BEFORE (vulnerable) snippet ends --- */
    config->ech_config = NULL;
}

int main(void)
{
    OperationConfig config = { 0 };
    if (parse_ech(&config, "public.example.com") != 0)
        return 1;

    printf("ech_config: %s\n", config.ech_config);
    config_free(&config);
    return 0;
}
