/*
 * Repo: redis (vendored copy: deps/lua/src/lua_bit.c, the LuaBitOp library)
 * Commit: 1f7c148be2cbacf7d50aa461c58b871e87cc5ed9
 * CVE: CVE-2024-31449
 * Original file: deps/lua/src/lua_bit.c
 * Original function: bit_tohex()
 *
 * Bug: bit_tohex(x, n) converts x to a hex string, where the second
 * argument n's magnitude picks how many hex digits to emit (negative n
 * selects uppercase hex digits, |n| is clamped to at most 8). The clamp is
 * done via `if (n < 0) n = -n;` followed by `if (n > 8) n = 8;`. When n is
 * exactly INT32_MIN, `-n` is itself INT32_MIN (negating the minimum
 * two's-complement int is undefined behavior / overflows back to the same
 * negative value), so `n` remains a large NEGATIVE number and the
 * `n > 8` clamp never fires. The subsequent loop
 * `for (i = (int)n; --i >= 0; )` is entered with `i` set to that huge
 * value reinterpreted/used as a byte count into a fixed `char buf[8]`,
 * writing far past the end of the 8-byte stack buffer. Reachable from an
 * authenticated Redis client via `EVAL "return bit.tohex(0, -2147483648)"`.
 */
#include <cstdint>

typedef int32_t lua_Number_int; /* stand-in for the Lua integer conversion */

/* Reconstructed near-verbatim from deps/lua/src/lua_bit.c (pre-fix). */
static void bit_tohex(unsigned int b, int32_t n, char *out)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    const char *hexdigits = "0123456789abcdef";
    char buf[8];
    int i;
    if (n < 0) { n = -n; hexdigits = "0123456789ABCDEF"; } /* n==INT32_MIN: -n stays INT32_MIN */
    if (n > 8) n = 8; /* never taken when n is still very negative */
    for (i = (int)n; --i >= 0; ) { buf[i] = hexdigits[b & 15]; b >>= 4; } /* i starts hugely out of range: OOB stack write */
    /* --- BEFORE (vulnerable) snippet ends --- */
    for (int k = 0; k < 8; k++) out[k] = buf[k];
}

int reproduce_bug(void)
{
    char out[8];
    /* bit.tohex(0, -2147483648) from Lua: n == INT32_MIN */
    bit_tohex(0u, (-2147483647 - 1), out);
    return 0;
}
