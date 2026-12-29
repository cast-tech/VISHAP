/*
 * Repo: openssl
 * Commit: 1a50b8139a6221d65bc526ab415c77b0561ff708
 * CVE: none
 * Original file: crypto/err/err_prn.c
 * Original function: print_fp() / ERR_print_errors_fp()
 *
 * NOTE - this is NOT a genuine CWE-590 instance (no free-of-non-heap call is
 * actually present in the BEFORE code below), included per the source
 * markdown's own "adjacent / related" framing: `BIO bio;` is stack-
 * allocated, and the code correctly AVOIDS ever calling BIO_free(&bio) on it
 * (which would have been the CWE-590 violation). Because that free never
 * happens, nothing here should register as a CWE-590 finding - the bug this
 * snippet actually demonstrates is a resource LEAK (CWE-401): the file-BIO
 * method's internal state, set up by BIO_set_fp(), is never released,
 * because the code has no safe way to run the BIO's cleanup logic on a
 * stack object. See CWE-590.md's "Example 2" note for the full reasoning.
 * Kept in this directory for completeness/documentation of the search, not
 * as an expected-detection fixture for c_cwe590_free_not_on_heap.sc.
 */

typedef struct BIO_METHOD BIO_METHOD;
typedef struct BIO BIO;
struct BIO {
    int dummy;
};

static BIO_METHOD *BIO_s_file(void);
static int BIO_set(BIO *b, BIO_METHOD *method);
static int BIO_set_fp(BIO *b, void *fp, int flags);
static int BIO_printf(BIO *bio, const char *fmt, ...);

/* --- BEFORE (vulnerable / leaking) snippet begins --- */
static int print_fp(const char *str, unsigned long len, void *fp)
{
    BIO bio;

    BIO_set(&bio, BIO_s_file());
    BIO_set_fp(&bio, fp, 0 /* BIO_NOCLOSE */);

    return BIO_printf(&bio, "%s", str);
}

static void ERR_print_errors_cb(int (*cb)(const char *, unsigned long, void *), void *u);

void ERR_print_errors_fp(void *fp)
{
    ERR_print_errors_cb(print_fp, fp);
}
/* --- BEFORE (vulnerable / leaking) snippet ends --- */
