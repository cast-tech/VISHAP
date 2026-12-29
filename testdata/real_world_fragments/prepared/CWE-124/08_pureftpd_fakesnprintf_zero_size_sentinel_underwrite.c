/*
 * Repo: jedisct1/pure-ftpd
 * Commit: 8b94d5c81056e50d391067147548cab044350ee3 ("Fix: Zero-length
 * buffer writes before start")
 * CVE: none
 * Original file: src/fakesnprintf.c
 * Original function: fakesnprintf_vsnprintf()
 *
 * Bug: Pure-FTPd ships its own portable snprintf()/vsnprintf()
 * re-implementation, used on platforms lacking HAVE_SNPRINTF /
 * HAVE_VSNPRINTF. fakesnprintf_vsnprintf() begins by writing a
 * one-byte sentinel into the LAST byte of the caller-supplied
 * destination buffer, before doing anything else:
 *
 *     int fakesnprintf_vsnprintf(char * const str_, const size_t size_,
 *                                const char *format, va_list va)
 *     {
 *         ...
 *         str = str_;
 *         size = size_;
 *         str_[size_ - 1U] = 1;
 *         while (size > 0U && *format != 0) { ... }
 *
 * `size_` is an unsigned `size_t`, and `str_[size_ - 1U] = 1;` runs
 * UNCONDITIONALLY, with no check that `size_ > 0` first. When a
 * caller passes `size_ == 0` (a valid, standard snprintf() argument
 * meaning "the destination has no usable capacity, just tell me the
 * would-be length"), `size_ - 1U` underflows: `0U - 1U` wraps around
 * to `SIZE_MAX`. The subsequent `str_[SIZE_MAX] = 1` is pointer
 * arithmetic `*(str_ + SIZE_MAX)`, which -- since pointer arithmetic
 * is modulo the address space -- lands exactly on `*(str_ - 1)`: one
 * byte immediately BEFORE the start of the (possibly zero-length, or
 * even NULL) caller-supplied buffer. The later `while (size > 0U ...)`
 * guard correctly skips the formatting loop for `size_ == 0`, but by
 * then the out-of-bounds write has already happened. The fix (by the
 * project's own maintainer) adds an early `if (size_ == 0U) return 0;`
 * before this line, matching the standard snprintf(..., 0, ...)
 * contract of never dereferencing the destination when its size is 0.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "stack-buffer-underflow" / "attempting to access ... bytes
 * to the left of" pointing directly at the `str_[size_ - 1U] = 1;`
 * line for a `size_ == 0` call.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* --- BEFORE (vulnerable) snippet begins: src/fakesnprintf.c --- */
static int
fakesnprintf_vsnprintf(char * const str_, const size_t size_,
                        const char *format, va_list va)
{
    char *str;
    size_t size;

    str = str_;
    size = size_;
    /* CWE-124: for size_ == 0, `size_ - 1U` underflows to SIZE_MAX, so
     * this writes to str_[-1] -- one byte before the destination
     * buffer -- before any size check has run. */
    str_[size_ - 1U] = 1;

    while (size > 0U && *format != 0) {
        if (*format != '%') {
            *str++ = *format++;
            size--;
            continue;
        }
        /* (formatting logic omitted: irrelevant to the size_==0 bug) */
        break;
    }
    (void)va;
    return (int)(str - str_);
}
/* --- BEFORE (vulnerable) snippet ends --- */

static int
fakesnprintf_snprintf(char * const str, const size_t size,
                       const char *format, ...)
{
    va_list va;
    int r;

    va_start(va, format);
    r = fakesnprintf_vsnprintf(str, size, format, va);
    va_end(va);
    return r;
}

int main(void)
{
    char buf[8];

    memset(buf, 'A', sizeof(buf));

    /* Standard, valid snprintf() usage: size_ == 0 asks "how long
     * would the formatted string be", writing nothing. Here it
     * instead writes one byte before buf[0] via the underflowed
     * sentinel index. */
    int n = fakesnprintf_snprintf(buf, 0, "hello %d", 42);

    printf("would-be length=%d\n", n);
    return 0;
}
