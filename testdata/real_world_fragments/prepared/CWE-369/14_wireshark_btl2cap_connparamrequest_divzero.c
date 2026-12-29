/*
 * Repo: wireshark/wireshark
 * Commit: 6308ae03d82a29a2e3d75e1c325c8a9f6c44dcdf ("BT L2CAP: avoid a
 *   division by 0", cherry-pick of d566531ae5874bfd63c2755cba95cd63b7a4a189)
 * CVE: CVE-2017-9344
 * Original file: epan/dissectors/packet-btl2cap.c
 * Original function: dissect_connparamrequest()
 * Bug: while dissecting a Bluetooth L2CAP "Connection Parameter Update
 *   Request" PDU, the dissector sanity-checks the advertised slave
 *   latency against a value derived from the packet's own
 *   `max_interval` field:
 *
 *       if (slave_latency >= 500 ||
 *           slave_latency > 10.0 * tvb_get_letohs(tvb, offset+2) /
 *                            (max_interval * 1.25))
 *
 *   `max_interval` is read straight from attacker-controlled packet
 *   bytes with no check that it is non-zero before being used as a
 *   divisor. A crafted L2CAP packet with `max_interval == 0` divides by
 *   zero while Wireshark dissects it. Fixed by short-circuiting with an
 *   explicit `max_interval == 0` check before the division is ever
 *   evaluated.
 * Fragment note: `tvb_get_letohs()` stubbed to a plain accessor over a
 *   byte buffer, matching how the real dissector reads little-endian
 *   16-bit fields out of the packet.
 */
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const unsigned char *data;
} tvbuff_t;

static uint16_t tvb_get_letohs(const tvbuff_t *tvb, int offset)
{
    return (uint16_t) (tvb->data[offset] | (tvb->data[offset + 1] << 8));
}

/*
 * Models dissect_connparamrequest()'s slave-latency sanity check.
 */
static int check_slave_latency(const tvbuff_t *tvb, int offset,
                                uint16_t max_interval)
{
    uint16_t slave_latency = tvb_get_letohs(tvb, offset);

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (slave_latency >= 500 ||
        slave_latency > 10.0 * tvb_get_letohs(tvb, offset + 2) /
                        (max_interval * 1.25)) /* divide by zero when
                                                   max_interval == 0 */
        return 1; /* expert_add_info(..., ei_btl2cap_parameter_mismatch) */
    /* --- BEFORE (vulnerable) snippet ends --- */

    return 0;
}

int main(void)
{
    /* Crafted L2CAP Connection Parameter Update Request: max_interval
       field set to 0. */
    unsigned char packet[4] = { 0x0A, 0x00, 0x05, 0x00 };
    tvbuff_t tvb = { packet };

    return check_slave_latency(&tvb, 0, /*max_interval=*/0);
}
