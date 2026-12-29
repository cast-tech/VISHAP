/*
 * Repo: varnishcache/varnish-cache
 * Commit: 427f5f77a389ddd3d5b3605ec78fc0c14146ad2c ("vsc: Avoid name
 * interpretation as a format string in VRT_VSC_Alloc()")
 * CVE: none
 * Original file: bin/varnishd/common/common_vsc.c
 * Original functions: VRT_VSC_Alloc(), vrt_vsc_mksegv()
 *
 * Bug: VRT_VSC_Alloc() is called by VCL-compiled code (e.g. from
 * director/backend vmods) with `nm` -- the object's VCL-defined name
 * -- and a separate printf-style `fmt`/`va` pair describing the VSM
 * counter segment to allocate. The BEFORE code combines them with
 * bprintf() into a local buffer:
 *     if (*fmt == '\0')
 *         bprintf(buf, "%s", nm);
 *     else
 *         bprintf(buf, "%s.%s", nm, fmt);
 *     vsg = vrt_vsc_mksegv(vc, VSC_CLASS, sd, buf, va);
 * -- and then passes that buffer, `buf` (which now contains `nm`
 * embedded verbatim), as the FORMAT STRING argument to
 * vrt_vsc_mksegv(), which forwards it straight into VSMW_Allocv(), a
 * printf-style variadic allocator. `va` is the argument list that was
 * only ever meant to satisfy `fmt`'s conversions -- it has no
 * connection to whatever bytes `nm` happens to contain. If a VCL
 * object's name contains a `%` character (director/backend names can
 * be built dynamically, e.g. from configuration data), those bytes are
 * interpreted by VSMW_Allocv()'s internal formatting as conversion
 * specifiers consuming `va`'s arguments out of sequence -- reading
 * past the supplied arguments (undefined behavior, a crash, or
 * incorrect VSM segment naming). Fixed by passing `nm` and `fmt`
 * through to vrt_vsc_mksegv()/VSMW_Allocv() as two separate arguments
 * -- one plain data, one format -- instead of pre-combining them into
 * a single string that is then (mis)used as the format string.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define VSC_CLASS "Varnish"

/* Stand-in for VSMW_Allocv(): a printf-style variadic allocator, like
 * the real one, whose `fmt` argument is a FORMAT STRING. */
static void *VSMW_Allocv(const char *category, const char *fmt, va_list va)
{
    char out[256];
    vsnprintf(out, sizeof(out), fmt, va); /* reads however many args
                                            * `fmt`'s specifiers claim */
    fprintf(stderr, "VSM segment [%s]: %s\n", category, out);
    return NULL;
}

static void *vrt_vsc_mksegv(const char *category, const char *fmt, va_list va)
{
    return VSMW_Allocv(category, fmt, va);
}

/* --- BEFORE (vulnerable) snippet begins --- */
static void *VRT_VSC_Alloc(const char *nm, const char *fmt, va_list va)
{
    char buf[1024];

    if (*fmt == '\0') {
        snprintf(buf, sizeof(buf), "%s", nm);
    } else {
        snprintf(buf, sizeof(buf), "%s.%s", nm, fmt);
    }

    /* CWE-134: `buf` embeds `nm` (a VCL-configured object name) and is
     * then used as the FORMAT STRING for the VSM allocator, while
     * `va` only ever corresponded to `fmt`'s own conversions. */
    return vrt_vsc_mksegv(VSC_CLASS, buf, va);
}
/* --- BEFORE (vulnerable) snippet ends --- */

static void *vsc_alloc(const char *nm, const char *fmt, ...)
{
    va_list ap;
    void *ret;
    va_start(ap, fmt);
    ret = VRT_VSC_Alloc(nm, fmt, ap);
    va_end(ap);
    return ret;
}

int main(void)
{
    /* A dynamically-named backend/director whose name embeds a stray
     * '%' -- e.g. built from configuration data without sanitization
     * -- is interpreted as a conversion specifier by VSMW_Allocv(),
     * with no corresponding argument supplied for it. */
    vsc_alloc("backend_100%_up", "");
    return 0;
}
