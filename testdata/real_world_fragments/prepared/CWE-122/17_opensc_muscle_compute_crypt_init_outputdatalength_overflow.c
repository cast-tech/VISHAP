/*
 * Repo: OpenSC/OpenSC
 * Commit: d306b1380643fd5469d0602e1528b76843ba922e
 *   ("muscle: Check buffer bounds to prevent heap overflow",
 *   GHSA-mqrp-f57m-gh66, found by AISLE in partnership with Red Hat)
 * CVE: none (no CVE ID found for GHSA-mqrp-f57m-gh66 as of writing)
 * Original file: src/libopensc/muscle.c
 * Original function: msc_compute_crypt_init()
 *
 * Bug: msc_compute_crypt_init() sends a MuscleCard "compute crypt
 * init" APDU and copies the card's response into the CALLER-supplied
 * `outputData` buffer, whose actual capacity is passed in via the
 * in/out parameter `*outputDataLength`:
 *
 *     if (apdu.sw1 == 0x90 && apdu.sw2 == 0x00) {
 *         short receivedData = outputBuffer[0] << 8 | outputBuffer[1];
 *         *outputDataLength = receivedData;
 *         if (receivedData > MSC_MAX_APDU)
 *             LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
 *         memcpy(outputData, outputBuffer + 2, receivedData);
 *         return 0;
 *     }
 *
 * `receivedData` is a 16-bit length the (possibly malicious/emulated)
 * card reports about ITSELF, read straight out of `outputBuffer`.
 * The only bound checked against it is `MSC_MAX_APDU`, the size of
 * the INTERNAL `outputBuffer` staging array -- never the caller's
 * ACTUAL `outputData` capacity, `*outputDataLength`, which the
 * function's own callers can (and legitimately do) set smaller than
 * `MSC_MAX_APDU` for smaller crypto operations. Any card response
 * whose declared length is larger than the caller's buffer but still
 * `<= MSC_MAX_APDU` makes `memcpy(outputData, outputBuffer + 2,
 * receivedData)` write past the end of the caller's heap allocation.
 * Fixed by comparing `receivedData` against `*outputDataLength` (the
 * caller's real capacity) and failing with `SC_ERROR_BUFFER_TOO_SMALL`
 * before the `memcpy()` runs.
 */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef unsigned char u8;
#define MSC_MAX_APDU 255

/* --- BEFORE (vulnerable) snippet begins: muscle.c:msc_compute_crypt_init() --- */
static int
msc_compute_crypt_init_handle_response(const u8 *outputBuffer, u8 *outputData,
                                        size_t *outputDataLength)
{
    /* card-controlled 16-bit length, taken from its own response */
    short receivedData = (short)(outputBuffer[0] << 8 | outputBuffer[1]);
    *outputDataLength = (size_t)receivedData;

    /* CWE-122: only bounds receivedData against MSC_MAX_APDU (the
     * size of the internal staging buffer) -- never against the
     * caller's actual outputData capacity. */
    if (receivedData > MSC_MAX_APDU)
        return -1;

    memcpy(outputData, outputBuffer + 2, (size_t)receivedData);
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    u8 outputBuffer[MSC_MAX_APDU + 2];
    memset(outputBuffer, 0x41, sizeof(outputBuffer));

    /* Card reports a response length of 200 bytes -- under
     * MSC_MAX_APDU (255), so the only check in place passes it. */
    outputBuffer[0] = 0x00;
    outputBuffer[1] = 200;

    /* But the caller only actually allocated a 16-byte output buffer
     * for this particular (small) crypto operation. */
    size_t output_capacity = 16;
    u8 *outputData = malloc(output_capacity);

    size_t outputDataLength = output_capacity;
    int r = msc_compute_crypt_init_handle_response(outputBuffer, outputData, &outputDataLength);

    free(outputData);
    return r;
}
