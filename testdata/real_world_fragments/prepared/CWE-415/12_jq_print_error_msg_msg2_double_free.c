/*
 * Repo: jqlang/jq
 * Commit: 3a1dab5396caa130ade494a426153ef8503a3443 ("Fix double-free
 * typo in print_error()")
 * CVE: none
 * Original file: execute.c
 * Original function: print_error()
 *
 * Bug: jq's `jv` type is a reference-counted tagged value freed via
 * jv_free(). print_error() extracts the error message from an invalid
 * `jv`, reformats it into a new value, and is supposed to release the
 * original once it's no longer needed:
 *
 *     jv msg = jv_invalid_get_msg(value);
 *     jv msg2;
 *     if (jv_get_kind(msg) == JV_KIND_STRING)
 *         msg2 = jv_string_fmt("jq: error: %s", jv_string_value(msg));
 *     else
 *         msg2 = jv_string_fmt("jq: error: <unknown>");
 *     jv_free(msg);                       -- msg correctly released here
 *
 *     if (jq->err_cb) jq->err_cb(jq->err_cb_data, msg2);
 *     else if (jv_get_kind(msg2) == JV_KIND_STRING)
 *         fprintf(stderr, "%s\n", jv_string_value(msg2));
 *     else
 *         fprintf(stderr, "jq: error: %s\n", strerror(ENOMEM));
 *     jv_free(msg);                       -- CWE-415: `msg` again, not `msg2`
 *
 * The final cleanup line is a copy-paste typo: it calls `jv_free(msg)`
 * a SECOND time -- `msg` was already fully released a few lines above
 * -- instead of `jv_free(msg2)`, which is the value actually still
 * live and owned at that point. The net effect on every call is a
 * double-free of `msg` (freeing already-freed reference-counted heap
 * memory a second time, corrupting the allocator) together with a
 * leak of `msg2` (never freed at all). The fix is the one-word change
 * `jv_free(msg2);`.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "attempting double-free" pointing at the final `jv_free(msg)`
 * call in print_error() below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>

#define JV_KIND_INVALID 0
#define JV_KIND_STRING  1

/* Minimal stand-in for jq's reference-counted `jv` type, sufficient to
 * reproduce the double-free: a freshly created string `jv` uniquely
 * owns a heap buffer, and jv_free() releases it -- exactly what the
 * real jv_free() does once a value's refcount reaches zero. */
typedef struct {
    int kind;
    char *str;
} jv;

static jv jv_invalid_get_msg(const char *embedded_msg)
{
    jv msg;
    msg.kind = JV_KIND_STRING;
    msg.str = strdup(embedded_msg);
    return msg;
}

static jv jv_string_fmt(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    jv r;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    r.kind = JV_KIND_STRING;
    r.str = strdup(buf);
    return r;
}

static int jv_get_kind(jv v) { return v.kind; }
static const char *jv_string_value(jv v) { return v.str; }

static void jv_free(jv v)
{
    if (v.kind == JV_KIND_STRING && v.str) {
        free(v.str);
    }
}

typedef struct { int has_cb; } jq_state;

/* --- BEFORE (vulnerable) snippet begins: execute.c, print_error() --- */
static void print_error(jq_state *jq, const char *embedded_msg)
{
    jv msg = jv_invalid_get_msg(embedded_msg);
    jv msg2;

    if (jv_get_kind(msg) == JV_KIND_STRING)
        msg2 = jv_string_fmt("jq: error: %s", jv_string_value(msg));
    else
        msg2 = jv_string_fmt("jq: error: <unknown>");
    jv_free(msg);

    if (jq->has_cb) {
        /* (callback path omitted: irrelevant to the double-free) */
    } else if (jv_get_kind(msg2) == JV_KIND_STRING) {
        fprintf(stderr, "%s\n", jv_string_value(msg2));
    } else {
        fprintf(stderr, "jq: error: %s\n", strerror(ENOMEM));
    }
    /* CWE-415: should be jv_free(msg2) -- `msg` was already freed
     * above, and this frees the same (now dangling) heap pointer a
     * second time, while msg2 leaks. */
    jv_free(msg);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    jq_state jq;

    jq.has_cb = 0;
    print_error(&jq, "syntax error near token 'null'");
    return 0;
}
