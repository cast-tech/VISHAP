/*
 * Repo: the-tcpdump-group/tcpdump
 * Commit: 1f2e3d10d4a81ba9c63e70f0f88b0944696bd293
 *   ("Fix an OOBR in lwapp_control_print().")
 * CVE: none
 * Original file: print-lwapp.c
 * Original functions: lwapp_control_print() (the index use),
 *   msg_elem_minlen[] (the array)
 *
 * Bug: LWAPP (Lightweight Access Point Protocol) control messages carry
 * a sequence of "message element" TLVs. Each element's on-the-wire type
 * byte is a full `uint8_t` (0-255) read straight from the packet:
 *
 *     uint8_t elem_type = GET_U_1(mehdr->type);
 *     ...
 *     if (elem_len < msg_elem_minlen[elem_type])
 *         ND_PRINT(" [too short!]");
 *
 * `msg_elem_minlen[]` is a designated-initializer array, declared with
 * NO explicit size:
 *
 *     static const uint16_t msg_elem_minlen[] = {
 *         [LWAPP_MSGELEM_AC_ADDRESS]     =  7,
 *         ...
 *         [LWAPP_MSGELEM_AC_IPV6_LIST]   = 16,   // highest index used: 141
 *     };
 *
 * The compiler sizes such an array to exactly (highest designated
 * index + 1) -- here 142 entries -- NOT to the full 256 values an
 * attacker-controlled `uint8_t` index can take. Every message-element
 * type byte from 142 through 255 (any value not assigned a symbolic
 * name in the enum, which is most of the 8-bit range) makes
 * `msg_elem_minlen[elem_type]` read past the end of the array: the
 * index's declared TYPE was validated (it is exactly a uint8_t, so it
 * can never be negative or absurdly large), but its VALUE was never
 * checked against the bounds of the specific array it indexes before
 * the read -- a textbook CWE-129 improper validation of array index.
 * Fixed by sizing the array explicitly to `[UINT8_MAX + 1]`, so every
 * possible uint8_t value is a valid, zero-initialized-by-default index.
 */
#include <stdint.h>
#include <stddef.h>

#define LWAPP_MSGELEM_AC_ADDRESS      1
#define LWAPP_MSGELEM_WTP_DESCRIPTOR  2
#define LWAPP_MSGELEM_AC_IPV6_LIST    141 /* highest designated index used */

/* --- BEFORE (vulnerable) snippet begins: print-lwapp.c --- */
static const uint16_t msg_elem_minlen[] = {
    [LWAPP_MSGELEM_AC_ADDRESS]     =  7,
    [LWAPP_MSGELEM_WTP_DESCRIPTOR] = 16,
    [LWAPP_MSGELEM_AC_IPV6_LIST]   = 16,
    /* CWE-129: no explicit array size given -- the compiler infers
     * `sizeof(msg_elem_minlen)/sizeof(uint16_t) == 142` (highest
     * designated index 141, plus one), NOT 256. */
};

static int
lwapp_check_elem_len(uint8_t elem_type, uint16_t elem_len)
{
    /* CWE-129: elem_type is a full, attacker-controlled uint8_t taken
     * directly from the wire (any value 0-255 is a syntactically valid
     * byte); it is used to index msg_elem_minlen[] with no check that
     * it is < the array's actual 142-entry size. */
    if (elem_len < msg_elem_minlen[elem_type])
        return -1; /* "too short" */
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A crafted LWAPP control message whose message-element type byte
     * is 200 -- a value with no symbolic name in the enum, well within
     * the valid uint8_t range, but past the 142-entry msg_elem_minlen[]
     * array bound. */
    uint8_t attacker_elem_type = 200;
    return lwapp_check_elem_len(attacker_elem_type, 4);
}
