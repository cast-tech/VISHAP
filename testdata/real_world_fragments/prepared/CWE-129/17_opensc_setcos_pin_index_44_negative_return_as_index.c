/*
 * Repo: OpenSC/OpenSC
 * Commit: 3715c068a6f4a4f9c82b4519cf4587332283d770
 *   ("setcos: Avoid negative indexing", CID 503461)
 * CVE: none
 * Original file: src/libopensc/card-setcos.c
 * Original functions: setcos_pin_index_44(), setcos_create_file_44()
 *
 * Bug: setcos_create_file_44() builds the ACL (access-control list)
 * bitmask for a new file, mapping each of up to 8 PIN-protected AC
 * operations to a small "PIN slot" index via setcos_pin_index_44(),
 * which returns the slot for a PIN it has already seen, adds it to
 * the tracking list if there's room, or -- if the list is already
 * full -- returns the OpenSC error code `SC_ERROR_INTERNAL` (a
 * negative int, -1400):
 *
 *     static int setcos_pin_index_44(int *pins, int len, int pin) {
 *         for (i = 0; i < len; i++) { ... }
 *         if (i == len)
 *             return SC_ERROR_INTERNAL;   // -1400
 *         return 0;
 *     }
 *
 * The caller used this return value DIRECTLY as an array index with
 * no check at all:
 *
 *     bCommands_pin[setcos_pin_index_44(pins, sizeof(pins)/sizeof(pins[0]),
 *                                       (int) bNumber)] |= 1 << i;
 *
 * `setcos_pin_index_44()`'s return type is a general-purpose `int`
 * that doubles as both "a valid slot index" (>= 0) and "an OpenSC
 * error code" (a large negative number) depending on outcome -- its
 * TYPE was never the problem (an `int` can obviously hold -1400), but
 * its VALUE was used as an array index with no check that it was a
 * valid, non-negative slot before the `|=` read-modify-write. When
 * the PIN-slot list fills up, this becomes
 * `bCommands_pin[-1400] |= 1 << i;` -- a wildly out-of-bounds
 * read-and-write, far outside the small `bCommands_pin` stack array.
 * Fixed by checking `if (pin_index < 0) return SC_ERROR_INTERNAL;`
 * right after the call, before ever indexing `bCommands_pin[]`.
 */
#include <stdint.h>
#include <string.h>

#define SC_ERROR_INTERNAL -1400
#define PIN_SLOTS 2 /* reduced from the real 14 for a reachable demo */

/* --- BEFORE (vulnerable) snippet begins: card-setcos.c --- */
static int
setcos_pin_index_44(int *pins, int len, int pin)
{
    int i;
    for (i = 0; i < len; i++) {
        if (pins[i] == pin)
            return i;
        if (pins[i] == -1) {
            pins[i] = pin;
            return i;
        }
    }
    if (i == len)
        return SC_ERROR_INTERNAL; /* -1400: list is full */
    return 0;
}

/* Mirrors setcos_create_file_44(): the tracking array and the ACL
 * bitmask array are both LOCAL to this function, exactly as in the
 * original -- and so is the vulnerable indexing expression, kept in
 * the same scope as the array declaration so a bounds sanitizer can
 * see its true, statically-known size. */
static void
setcos_create_file_44_set_pin_acs(int bNumber_1, int bNumber_2, int bNumber_3)
{
    int pins[PIN_SLOTS] = {-1, -1};
    uint8_t bCommands_pin[PIN_SLOTS];
    memset(bCommands_pin, 0, sizeof(bCommands_pin));

    /* CWE-129: the return value of setcos_pin_index_44() -- which can
     * be the negative error code SC_ERROR_INTERNAL -- is used
     * directly as an array index with no validation at all. */
    bCommands_pin[setcos_pin_index_44(pins, PIN_SLOTS, bNumber_1)] |= (uint8_t)(1 << 7);
    bCommands_pin[setcos_pin_index_44(pins, PIN_SLOTS, bNumber_2)] |= (uint8_t)(1 << 6);
    bCommands_pin[setcos_pin_index_44(pins, PIN_SLOTS, bNumber_3)] |= (uint8_t)(1 << 5);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A file whose AC operations reference 3 distinct PIN numbers,
     * one more than the 2-slot tracking list can hold -- exactly the
     * "list is full" case setcos_pin_index_44() signals with
     * SC_ERROR_INTERNAL, on the 3rd call. */
    setcos_create_file_44_set_pin_acs(1, 2, 3);
    return 0;
}
