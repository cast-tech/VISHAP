/*
 * Repo: the-tcpdump-group/tcpdump
 * Commit: 39582c04cc5e34054b2936b423072fb9df2ff6ef
 *   ("CVE-2017-13042/HNCP: add DHCPv6-Data bounds checks")
 * CVE: CVE-2017-13042
 * Original file: print-hncp.c
 * Original function: dhcpv6_print()
 *
 * Bug: dhcpv6_print() walks the "DHCPv6-Data" TLV list nested inside an
 * HNCP (Home Networking Control Protocol) packet. `cp` points at exactly
 * `length` remaining bytes of the captured packet buffer. Each loop
 * iteration reads a 4-byte TLV header (a 2-byte type, then a 2-byte
 * optlen) straight from `cp + i`:
 *
 *     i = 0;
 *     while (i < length) {
 *         tlv = cp + i;
 *         type = EXTRACT_16BITS(tlv);
 *         optlen = EXTRACT_16BITS(tlv + 2);
 *         value = tlv + 4;
 *         ...
 *         i += 4 + optlen;
 *     }
 *
 * The BEFORE code never checks that at least 4 bytes remain
 * (`i + 4 <= length`) before reading the header, nor that the claimed
 * `optlen` payload actually fits in what remains (`i + 4 + optlen <=
 * length`) before walking DNS_SERVERS/SNTP_SERVERS/DOMAIN_LIST option
 * payloads. A capture truncated right after (or in the middle of) a TLV
 * header therefore makes `EXTRACT_16BITS(tlv + 2)` -- and, further down,
 * the option-payload walkers -- read past the end of the `length`-byte
 * packet buffer. Fixed by adding `if (i + 4 > length) return -1;` before
 * the header read, and a second check before trusting `optlen`.
 */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define EXTRACT_16BITS(p) \
    ((uint16_t)(((uint16_t)((const uint8_t *)(p))[0] << 8) | \
                ((const uint8_t *)(p))[1]))

/* --- BEFORE (vulnerable) snippet begins: print-hncp.c:dhcpv6_print() --- */
static int
dhcpv6_print(const uint8_t *cp, unsigned int length)
{
    unsigned int i, t;
    const uint8_t *tlv, *value;
    uint16_t type, optlen;
    int sum = 0;

    i = 0;
    while (i < length) {
        /* CWE-126: no check that 4 bytes remain before reading the TLV
         * header -- on a capture truncated right after the type field,
         * this reads 2 bytes past the end of the `length`-byte buffer. */
        tlv = cp + i;
        type = EXTRACT_16BITS(tlv);
        optlen = EXTRACT_16BITS(tlv + 2);
        value = tlv + 4;

        switch (type) {
            case 0x0002: /* DH6OPT_DNS_SERVERS-like TLV */
                if (optlen % 16 != 0)
                    return -1;
                for (t = 0; t < optlen; t += 16)
                    sum += value[t];
                break;
            default:
                break;
        }

        i += 4 + optlen;
    }
    return sum;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A truncated capture: only the 2-byte TLV "type" field is actually
     * present in this exact-size heap allocation. The BEFORE code still
     * unconditionally reads the next 2 bytes as "optlen". */
    unsigned int length = 2;
    uint8_t *cp = malloc(length);
    memset(cp, 0, length);
    cp[0] = 0x00;
    cp[1] = 0x02; /* type = 0x0002 */

    int r = dhcpv6_print(cp, length);
    free(cp);
    return r;
}
