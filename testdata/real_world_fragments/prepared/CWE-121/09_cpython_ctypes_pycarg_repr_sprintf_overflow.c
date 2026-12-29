/*
 * Repo: cpython (python/cpython)
 * Commit: 916610ef90a0d0761f08747f7b0905541f0977c7 (backported as
 *         c347cbe694743cee120457aa6626712f7799a932 / d9b8f138b7df3b455 /
 *         34df10a9a16b38d54421eeeaf73ec89828563be7 / ece5dfd403dac211f8d3c7
 *         for 3.9/3.8/3.7/3.6)
 * CVE: CVE-2021-3177
 * Original file: Modules/_ctypes/callproc.c
 * Original function: PyCArg_repr()
 *
 * Bug: PyCArg_repr() formats a ctypes parameter's repr into a fixed 256-byte
 * stack buffer with sprintf(). For the 'd' (c_double) and 'f' (c_float)
 * tags it uses the "%f" conversion, which -- unlike "%g" -- always expands
 * to the FULL fixed-point decimal representation of the value. A
 * sufficiently large-magnitude double (e.g. close to DBL_MAX, ~1.8e308)
 * formatted with %f produces on the order of 300+ digits before the
 * decimal point, comfortably exceeding the 256-byte buffer and smashing
 * the stack. Since ctypes.c_double()/c_longdouble() values are directly
 * attacker-controllable in many embedding/RPC scenarios, this is a
 * classic untrusted-input-drives-format-width stack overflow.
 */
#include <cstdio>
#include <cstring>

/* Minimal stand-ins for the parts of PyCArgObject/tag dispatch that matter;
 * only the 'd' (double) path -- the actual overflow path -- and enough of
 * the switch to keep the shape faithful are kept. */
typedef struct {
    char tag;
    union {
        double d;
        float f;
        long l;
        void *p;
    } value;
} PyCArgObject;

/* Reconstructed near-verbatim from Modules/_ctypes/callproc.c. Returns the
 * formatted buffer contents (in the real code, wrapped via
 * PyUnicode_FromString(buffer) into a Python str). */
static void PyCArg_repr(char *out, size_t outsz, PyCArgObject *self)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    char buffer[256];
    switch (self->tag) {
    case 'd':
        sprintf(buffer, "<cparam '%c' (%f)>", self->tag, self->value.d);
        break;
    case 'f':
        sprintf(buffer, "<cparam '%c' (%f)>", self->tag, self->value.f);
        break;
    default:
        sprintf(buffer, "<cparam '%c' at %p>", self->tag, (void *)self);
        break;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
    snprintf(out, outsz, "%s", buffer); /* harness-only: copy result out */
}

int reproduce_bug(void)
{
    PyCArgObject arg;
    arg.tag = 'd';
    arg.value.d = 1.7e308; /* near DBL_MAX; %f expands to 300+ digit string,
                               overflowing the 256-byte stack buffer */
    char out[8192];
    PyCArg_repr(out, sizeof(out), &arg);
    return 0;
}
