/*
 * Repo: OpenSC/OpenSC
 * Commit: d048fefc8ac47c9e83c46009a1c2c0dc90f3d24a
 *   ("pteid: Avoid global buffer underflow")
 * CVE: none
 * Original file: src/libopensc/pkcs15-pteid.c
 * Original function: sc_pkcs15emu_pteid_init()
 *
 * Bug: while building the internal PKCS#15 emulation for a
 * Portuguese Citizen Card (pteid), each PIN object's human-readable
 * label is looked up in a fixed 3-entry table using the PIN's
 * `auth_id`, a single byte parsed straight out of the card's ODF/AODF
 * structures:
 *
 *     static const char *pteid_pin_names[3] = {
 *         "Auth PIN", "Sign PIN", "Address PIN"
 *     };
 *     ...
 *     strlcpy(p15_obj->label,
 *             pteid_pin_names[pin_info->auth_id.value[0]-1],
 *             sizeof(p15_obj->label));
 *
 * `pin_info->auth_id.value[0]` is an unsigned byte taken from
 * card-supplied data with no validation that it is in the expected
 * 1..3 range before this subtraction. A crafted/corrupted card (or a
 * PKCS#15 AODF entry with auth_id 0, or any value >3) makes the index
 * `-1` (or, for larger card-supplied values, an index past the end of
 * the array). With `auth_id.value[0] == 0`, `pteid_pin_names[-1]`
 * reads one `const char *` slot BEFORE the start of the 3-entry
 * global array -- whatever garbage is found there is then
 * dereferenced by `strlcpy()` as if it were a valid C string. Fixed
 * by rejecting `auth_id.value[0] < 1 || auth_id.value[0] > 3` before
 * ever indexing the table.
 */
#include <string.h>
#include <stdint.h>

#define LABEL_SIZE 32

typedef struct { uint8_t value[8]; } auth_id_t;
typedef struct { auth_id_t auth_id; } sc_pkcs15_auth_info_t;

/* --- BEFORE (vulnerable) snippet begins: pkcs15-pteid.c --- */
static void
pteid_set_pin_label(char *label, const sc_pkcs15_auth_info_t *pin_info)
{
    static const char *pteid_pin_names[3] = {
        "Auth PIN", "Sign PIN", "Address PIN"
    };

    /* CWE-127: auth_id.value[0] comes straight from card-supplied
     * PKCS#15 data with no range check before this subtraction --
     * a value of 0 makes the index -1, reading one slot before the
     * start of the global pteid_pin_names[] array. */
    strncpy(label, pteid_pin_names[pin_info->auth_id.value[0] - 1], LABEL_SIZE - 1);
    label[LABEL_SIZE - 1] = '\0';
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char label[LABEL_SIZE];
    sc_pkcs15_auth_info_t pin_info;
    memset(&pin_info, 0, sizeof(pin_info));

    /* A crafted card whose AODF entry declares auth_id 0 -- a value
     * the parser accepts but this code never validates before
     * subtracting 1 and indexing the table. */
    pin_info.auth_id.value[0] = 0;

    pteid_set_pin_label(label, &pin_info);
    return (int)strlen(label);
}
