/*
 * Repo: FreeRDP/FreeRDP
 * Commit: 385c0596e10d2768feeb9b05fb2b61c6bb2c9631
 *   (merge of "fix_heap_overflow_in_write_client_data_blocks")
 * CVE: none
 * Original file: libfreerdp/core/gcc.c
 * Original function: gcc_write_client_monitor_data()
 *
 * Bug: while building the GCC "Client Monitor Data" block of the RDP
 * connection-initiation PDU, the writer computes how many bytes it is
 * about to write based on the (locally configured, but not tightly
 * bounded before this point) number of monitors, then writes that
 * many bytes directly into the output stream `s` -- a heap buffer
 * with a fixed capacity, previously allocated with `Stream_New(NULL,
 * 1024)` -- with NO check that the stream actually has that much
 * room left:
 *
 *     if (settings->MonitorCount > 1) {
 *         length = (20 * settings->MonitorCount) + 12;
 *         gcc_write_user_data_header(s, CS_MONITOR, length);
 *         Stream_Write_UINT32(s, 0);
 *         Stream_Write_UINT32(s, settings->MonitorCount);
 *         for (i = 0; i < settings->MonitorCount; i++) {
 *             ... Stream_Write_UINT32() x5 per monitor ...
 *         }
 *     }
 *
 * `Stream_Write_UINT32()` unconditionally advances the stream's write
 * pointer and writes 4 bytes, trusting the caller to have already
 * ensured enough capacity remains -- it performs no bounds check of
 * its own. Since nothing here calls `Stream_EnsureRemainingCapacity()`
 * (or grows the stream) before writing, a `MonitorCount` large enough
 * that `20 * MonitorCount + 12` exceeds the stream's actual remaining
 * capacity makes every `Stream_Write_UINT32()` in the loop write past
 * the end of the underlying heap allocation. Fixed by returning a
 * `BOOL` from every `gcc_write_client_*` function in the chain and
 * calling `Stream_EnsureRemainingCapacity(s, length)` (which grows the
 * stream's heap allocation as needed) immediately after computing
 * `length` and before any of these writes.
 * Fragment note: `wStream` reduced to its buffer/capacity/position
 * fields; `Stream_Write_UINT32()` reduced to the same unchecked
 * "write 4 bytes, advance position" it really is.
 */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t *buffer;
    size_t capacity;
    size_t position;
} wStream;

static wStream *Stream_New(size_t capacity)
{
    wStream *s = malloc(sizeof(wStream));
    s->buffer = malloc(capacity); /* exact-size heap allocation */
    s->capacity = capacity;
    s->position = 0;
    return s;
}

/* Real FreeRDP semantics: writes 4 bytes and advances position with NO
 * bounds check of its own -- callers are expected to have already
 * ensured enough capacity remains. */
static void Stream_Write_UINT32(wStream *s, uint32_t v)
{
    memcpy(s->buffer + s->position, &v, sizeof(v));
    s->position += sizeof(v);
}

typedef struct {
    uint32_t MonitorCount;
} rdpSettings;

/* --- BEFORE (vulnerable) snippet begins: gcc.c:gcc_write_client_monitor_data() --- */
static void
gcc_write_client_monitor_data(wStream *s, rdpSettings *settings)
{
    uint32_t i;
    uint16_t length;

    if (settings->MonitorCount > 1) {
        length = (uint16_t)((20 * settings->MonitorCount) + 12);
        /* CWE-122: `length` is never checked against the stream's
         * actual remaining capacity, and no
         * Stream_EnsureRemainingCapacity()-equivalent call grows the
         * heap buffer before these writes begin. */
        Stream_Write_UINT32(s, 0);                   /* flags */
        Stream_Write_UINT32(s, settings->MonitorCount); /* monitorCount */

        for (i = 0; i < settings->MonitorCount; i++) {
            Stream_Write_UINT32(s, 0); /* left */
            Stream_Write_UINT32(s, 0); /* top */
            Stream_Write_UINT32(s, 0); /* right */
            Stream_Write_UINT32(s, 0); /* bottom */
            Stream_Write_UINT32(s, 0); /* flags */
        }
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A locally configured monitor layout large enough that the
     * computed write length exceeds this fixed-capacity stream's
     * actual remaining room. */
    wStream *s = Stream_New(64); /* small heap buffer, like a stream
                                     that has already been partially
                                     filled by earlier blocks */
    rdpSettings settings;
    settings.MonitorCount = 8; /* 20*8+12 = 172 bytes > 64-byte buffer */

    gcc_write_client_monitor_data(s, &settings);

    free(s->buffer);
    free(s);
    return 0;
}
