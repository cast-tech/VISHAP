/*
 * Repo: systemd
 * Commit: 83436d4b7e9e2514bb32b89765ce33ad57f53224
 * CVE: none (Coverity CID#1657828)
 * Original file: src/udev/scsi_id/scsi_id.c
 * Original function: per_dev_options()
 *
 * Bug: option_get_synopsis() returns a heap-allocated string. Its return
 * value was passed directly, inline, as an argument to
 * log_error_errno()/strnull() without ever being captured in a variable,
 * so the allocated string was never freed.
 */
#include <stdlib.h>
#include <string.h>

static char *option_get_synopsis(int opt, const char *sep, int show_metavar)
{
    (void)opt; (void)show_metavar;
    char *buf = malloc(32);
    if (buf) strcpy(buf, sep);
    return buf;
}
static const char *strnull(const char *s) { return s ? s : "(null)"; }
static int log_error_errno_stub(int err, const char *fmt, const char *arg)
{ (void)fmt; (void)arg; return err; }

struct scsi_id_option { int opt; char *arg; };

int per_dev_options_case(struct scsi_id_option opts, int is_page_code)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (is_page_code) {
        /* ... parse_page_code(opts.arg, page_code) path omitted ... */
        return 0;
    } else
        return log_error_errno_stub(-22 /* EINVAL */,
                               "Option %s not supported in the config file.",
                               strnull(option_get_synopsis(opts.opt, "/", 0)));
                               /* leaks the string returned by option_get_synopsis() */
    /* --- BEFORE (vulnerable) snippet ends --- */
}
