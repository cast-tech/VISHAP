/*
 * Repo: exim/exim (code.exim.org/exim/exim)
 * Commit: aae0c4c3fba1f7e50971ba250ddbbedb583d48a6
 * CVE: CVE-2026-48840
 * Original file: src/src/proxy.c
 * Original function: PROXYv2 header handling (the switch over hdr.v2.fam)
 *
 * Bug: Exim's PROXY-protocol-v2 parser reads a fixed-size header struct
 * `hdr.v2` from the network with a single recv(), then dispatches on the
 * declared address family (hdr.v2.fam). Before this fix, there was only
 * one length check performed against the overall PROXYv2 preamble
 * ("ret >= 16"), never a per-family minimum-payload check. A frame
 * declaring address family 0x21 (TCPv6) together with a payload length
 * of 0 passes that one existing check, so the TCPv6 case copies 16
 * bytes out of hdr.v2.addr.ip6.src_addr into the connection's sender
 * address -- but those 16 bytes were never actually received from the
 * network (the declared/actual payload was empty); they are whatever
 * uninitialized stack bytes were sitting in the `hdr` union when the
 * function was entered. That uninitialized stack content is then
 * formatted as an IPv6 address string and echoed back to the attacker
 * in the SMTP greeting banner -- an ASLR-defeating stack-memory
 * disclosure reachable with a single unauthenticated connection from an
 * address listed in hosts_proxy.
 */
#include <string.h>
#include <stdint.h>

typedef struct {
    uint16_t len;         /* declared PROXYv2 payload length, network order */
    unsigned char fam;    /* address family: 0x11 = TCPv4, 0x21 = TCPv6 */
    union {
        struct { unsigned char src_addr[4]; } ip4;
        struct { unsigned char src_addr[16]; } ip6;
    } addr;
} proxy_v2_hdr;

typedef union { proxy_v2_hdr v2; unsigned char raw[64]; } proxy_hdr_u;

static uint16_t ntohs_stub(uint16_t v) { return v; }

/* Simulates recv(): only `ret` bytes are actually filled in from the
   network; the rest of `hdr` (declared on the caller's stack) retains
   whatever uninitialized bytes were there before. */
static int recv_proxy_preamble_stub(proxy_hdr_u *hdr, int declared_len,
                                     unsigned char fam)
{
    memset(hdr, 0, 12); /* only the 12-byte PROXYv2 signature/preamble arrives */
    hdr->v2.fam = fam;
    hdr->v2.len = declared_len; /* attacker-controlled: claims 0 payload bytes */
    /* hdr->v2.addr.ip6.src_addr[] (16 bytes) is NEVER written here --
       it remains whatever was already on the stack */
    return 16; /* only the fixed preamble length was actually received */
}

/* real code: proxy.c, PROXYv2 handling */
static int handle_proxy_v2(char *out_ipstr, int out_ipstr_len)
{
    proxy_hdr_u hdr;
    int ret = recv_proxy_preamble_stub(&hdr, /*declared_len=*/0, /*fam=*/0x21);

    if(ret >= 16 /* only the overall-preamble length was ever checked */) {
        switch(hdr.v2.fam) {
        case 0x11: /* TCPv4 address type */
            memcpy(out_ipstr, hdr.v2.addr.ip4.src_addr, 4);
            return 1;
        /* --- BEFORE (vulnerable) snippet begins --- */
        case 0x21: /* TCPv6 address type */
            /* BUG: no check that ntohs_stub(hdr.v2.len) >= 36 (the real
               TCPv6 payload size) before trusting hdr.v2.addr.ip6.src_addr;
               with declared len == 0, these 16 bytes were never actually
               received and are uninitialized stack memory */
            memmove(out_ipstr, hdr.v2.addr.ip6.src_addr, 16);
            return 1;
        /* --- BEFORE (vulnerable) snippet ends --- */
        default:
            break;
        }
    }
    (void)ntohs_stub;
    (void)out_ipstr_len;
    return 0;
}

void simulate_exim_proxy_v2_tcpv6_zero_len(void)
{
    char sender_ip[16];
    handle_proxy_v2(sender_ip, sizeof(sender_ip));
    /* sender_ip now holds uninitialized stack bytes, about to be
       formatted into the SMTP greeting banner */
}
