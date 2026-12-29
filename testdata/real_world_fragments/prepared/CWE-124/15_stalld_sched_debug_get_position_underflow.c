/*
 * Repo: clrkwllms/stalld (Red Hat's "stall daemon" for RT kernels;
 * mainline at https://gitlab.com/rt-linux-tools/stalld)
 * Commit: af14d861eb... ("stalld: fix buffer underflow in
 * sched_debug_get")
 * CVE: none
 * Original file: src/sched_debug.c
 * Original function: sched_debug_get()
 *
 * Bug: sched_debug_get() reads /sys/kernel/debug/sched/debug (or
 * similar) into `buffer` with a do/while loop, tracking how many
 * bytes were read so far in `position`:
 *
 *     int position = 0;
 *     do {
 *         retval = read(fd, &buffer[position], size - position);
 *         if (retval < 0) goto out_close_fd;
 *         position += retval;
 *     } while (retval > 0 && position < size);
 *
 *     buffer[position-1] = '\0';
 *
 * If the very FIRST `read()` call returns 0 (an empty/truncated
 * sched_debug file, or one that returns EOF immediately -- both
 * plausible if the file is procfs/debugfs-backed and something races
 * or truncates it), the `do { ... } while` loop body still runs
 * exactly once via `do/while`'s "run first, check after" semantics:
 * `position` stays 0, the loop condition (`retval > 0`) is then false,
 * and it exits with `position == 0`. The unconditional
 * `buffer[position-1] = '\0';` then computes `buffer[-1]` -- a
 * CWE-124 negative-index write ONE BYTE BEFORE the start of `buffer`.
 * Fixed by guarding the write with `if (position > 0)`.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "heap-buffer-overflow ... WRITE of size 1 ... located
 * 1 bytes before" the `buffer` heap region at the
 * `buffer[position-1] = '\0';` line below, for a simulated empty read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Simulates open()+read() against an empty/truncated sched_debug
 * file: the very first read() call returns 0 (EOF immediately),
 * exactly the condition this fragment demonstrates. */
static ssize_t read_stub_empty(int fd, char *buf, size_t count)
{
    (void) fd;
    (void) buf;
    (void) count;
    return 0;
}

/* --- BEFORE (vulnerable) snippet begins: src/sched_debug.c,
 * sched_debug_get() --- */
static int
sched_debug_get(char *buffer, int size)
{
    int position = 0;
    int retval;
    int fd = 0; /* stand-in fd; the real code opens
                   config_sched_debug_path */

    do {
        retval = (int) read_stub_empty(fd, &buffer[position], (size_t)(size - position));
        if (retval < 0)
            return 0;

        position += retval;

    } while (retval > 0 && position < size);

    /* CWE-124: if the file yielded zero bytes on the very first read,
     * position is still 0 here, and buffer[position-1] underwrites
     * one byte before buffer's start. */
    buffer[position - 1] = '\0';

    return position;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    const int size = 64;
    char *buffer = malloc((size_t) size);
    memset(buffer, 'A', (size_t) size);

    int n = sched_debug_get(buffer, size);

    printf("sched_debug_get returned %d\n", n);

    free(buffer);
    return 0;
}
