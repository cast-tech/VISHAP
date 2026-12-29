/*
 * Repo: php/php-src
 * Commit: ab061f95ca966731b1c84cf5b7b20155c0a1c06a
 *   ("Fix bug #78599 (env_path_info underflow can lead to RCE)")
 * CVE: CVE-2019-11043
 * Original file: sapi/fpm/fpm/fpm_main.c
 * Original function: init_request_info()
 * Bug: when reconstructing PATH_INFO by walking SCRIPT_FILENAME back
 *   through '/' to find the real script file, the code computes
 *   `slen = len - ptlen` (how many characters were stripped off the
 *   translated path) and `pilen = strlen(env_path_info)`, then computes
 *
 *       path_info = env_path_info ? env_path_info + pilen - slen : NULL;
 *
 *   with no check that `pilen >= slen`. With certain FastCGI front-end
 *   configurations (e.g. nginx `fastcgi_split_path_info` combined with an
 *   empty/short PATH_INFO and a crafted SCRIPT_FILENAME/PATH_TRANSLATED),
 *   `slen` can exceed `pilen`, making `pilen - slen` negative -- so
 *   `path_info` ends up pointing BEFORE the start of the heap-allocated
 *   `env_path_info` buffer. The code then does `path_info[0] = 0;`,
 *   writing a NUL byte into memory before that buffer -- an attacker
 *   with the right request shape can turn this into remote code
 *   execution (the widely-reported "PHP-FPM RCE" issue). The fix adds a
 *   `pilen > slen` guard so `path_info` is only computed (and only
 *   dereferenced) when the subtraction cannot go negative.
 * Fragment note: reduced to the two integer computations and the write
 *   that actually matters; `env_path_info` is modeled as a heap buffer
 *   allocated via strdup() of a FastCGI-supplied environment variable,
 *   matching how it is populated in the real fpm_main.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Models init_request_info()'s PATH_INFO-recovery step: `pt` is the
 * truncated SCRIPT_FILENAME/PATH_TRANSLATED path found to exist on
 * disk (`len` its original length, `ptlen` its truncated length), and
 * `env_path_info` is the (possibly empty/short) PATH_INFO FastCGI
 * parameter supplied by the front-end web server.
 */
static void fixup_path_info(char *env_path_info, int len, int ptlen)
{
    int slen = len - ptlen;                 /* chars stripped off the path */
    int pilen = env_path_info ? (int) strlen(env_path_info) : 0;

    /* --- BEFORE (vulnerable) snippet begins --- */
    char *path_info = env_path_info ? env_path_info + pilen - slen : NULL;
    int tflag = (path_info != NULL);

    if (tflag) {
        char old = path_info[0];
        path_info[0] = 0;    /* OOB write when slen > pilen: path_info
                                 points before env_path_info's allocation */
        printf("script name candidate: %s\n", env_path_info);
        path_info[0] = old;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* A short/empty PATH_INFO from the front-end (heap-allocated, as it
       is in the real FastCGI environment-variable handling). */
    char *env_path_info = strdup("");

    /* SCRIPT_FILENAME was translated down by more characters (slen) than
       env_path_info is long (pilen == 0 here), driving path_info
       negative relative to env_path_info's allocation. */
    int len = 40;   /* original PATH_TRANSLATED length */
    int ptlen = 5;  /* length after stripping back to an existing file */

    fixup_path_info(env_path_info, len, ptlen);

    free(env_path_info);
    return 0;
}
