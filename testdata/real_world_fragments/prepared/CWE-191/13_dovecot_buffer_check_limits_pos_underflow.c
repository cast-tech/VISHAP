/*
 * Repo: dovecot/core
 * Commit: 52ad7565d6612ef4ec8cff0db3a6f43a783cbbb0 ("lib: Fix unsigned
 * underflow in buffer_check_limits() bounds check")
 * CVE: none
 * Original file: src/lib/buffer.c
 * Original function: buffer_check_limits()
 *
 * Bug: buffer_check_limits() is dovecot's core bounds-check, called
 * before essentially every write into a `buffer_t` -- the growable
 * byte-buffer abstraction used throughout the codebase (IMAP/POP3/LMTP
 * protocol parsing, string building, etc.). It is meant to i_panic()
 * (a controlled, safe abort) whenever a write at offset `pos` of
 * `data_size` bytes would exceed the buffer's `max_size`:
 *     if (unlikely(buf->max_size - pos < data_size))
 *         i_panic("Buffer write out of range (%zu + %zu)", pos, data_size);
 * `pos` and `buf->max_size` are both `size_t` (unsigned). If a caller
 * ever computes a `pos` that is already GREATER than `buf->max_size`
 * (e.g. from an offset derived from attacker-influenced protocol
 * data, or an off-by-one/miscomputed insertion offset elsewhere), the
 * subtraction `buf->max_size - pos` underflows and wraps around to a
 * huge unsigned value -- making `... < data_size` almost always
 * FALSE. The safety panic that was supposed to catch this
 * out-of-range write therefore never fires, and the write is allowed
 * to proceed, corrupting memory beyond the buffer's intended bound
 * instead of aborting safely. Fixed by adding an explicit
 * `pos > buf->max_size ||` guard before the subtraction can ever run.
 */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
	unsigned char *data;
	size_t used;
	size_t max_size; /* fixed capacity for this repro */
} real_buffer;

/* --- BEFORE (vulnerable) snippet begins --- */
static int buffer_check_limits(real_buffer *buf, size_t pos, size_t data_size)
{
	/* CWE-191: if `pos` is already > buf->max_size, this subtraction
	 * underflows (both operands are size_t / unsigned) and wraps to a
	 * huge value, defeating the "< data_size" out-of-range check. */
	if (buf->max_size - pos < data_size) {
		fprintf(stderr, "PANIC: Buffer write out of range (%zu + %zu)\n",
				pos, data_size);
		return -1; /* the real code calls i_panic() and aborts here */
	}
	return 0;
}

static void buffer_write(real_buffer *buf, size_t pos, const void *src,
		size_t data_size)
{
	if (buffer_check_limits(buf, pos, data_size) < 0) {
		return; /* real code never reaches here: i_panic() aborts */
	}
	/* Reached even though pos+data_size is actually out of range,
	 * because the underflowed check above spuriously passed. */
	memcpy(buf->data + pos, src, data_size);
	if (pos + data_size > buf->used)
		buf->used = pos + data_size;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	real_buffer buf;
	buf.max_size = 16;
	buf.data = (unsigned char *)malloc(buf.max_size);
	buf.used = 0;

	/* A caller-computed `pos` that is already beyond max_size -- e.g.
	 * from a miscomputed/attacker-influenced offset elsewhere in the
	 * protocol parser -- drives buf->max_size - pos to underflow. */
	size_t bad_pos = buf.max_size + 8; /* 24: just past the 16-byte heap
										   allocation, comfortably inside
										   ASan's redzone */
	char payload[8] = "OVERRUN";

	printf("attempting write at pos=%zu (max_size=%zu) with %zu bytes\n",
			bad_pos, buf.max_size, sizeof(payload));

	buffer_write(&buf, bad_pos, payload, sizeof(payload));

	printf("buffer_write returned without the intended panic -- the "
		   "out-of-range check was defeated by the underflow\n");
	free(buf.data);
	return 0;
}
