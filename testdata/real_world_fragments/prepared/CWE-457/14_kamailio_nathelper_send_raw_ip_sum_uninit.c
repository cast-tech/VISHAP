/*
 * Repo: kamailio/kamailio
 * Commit: 7cbbd8fb22ac0d57a5dd3883dee185b3bc0601e2 ("nathelper: Fix
 * uninitialized data")
 * CVE: none
 * Original file: src/modules/nathelper/nathelper.c
 * Original function: send_raw()
 *
 * Bug: send_raw() builds a raw IPv4/UDP "NAT keepalive" packet
 * directly on a stack buffer, `unsigned char packet[50];`, which is
 * never zero-initialized. It overlays a `struct ip *ip` on that
 * buffer and sets each header field individually -- ip_v, ip_hl,
 * ip_tos, ip_len, ip_id, ip_off, ip_ttl, ip_p, ip_src, ip_dst -- but
 * the BEFORE code never assigns `ip->ip_sum` before computing the
 * checksum over the whole header:
 *     ip->ip_ttl = 69;
 *     ip->ip_p = 17;
 *     ip->ip_src.s_addr = s_ip;
 *     ip->ip_dst.s_addr = to->sin.sin_addr.s_addr;
 *     ip->ip_sum = raw_checksum((unsigned char *)ip, sizeof(struct ip));
 * raw_checksum() reads across the ENTIRE `struct ip`, including the
 * still-uninitialized `ip_sum` field itself (whatever bytes happen to
 * be left on the stack from earlier function calls), so the resulting
 * "checksum" is computed over data that includes uninitialized stack
 * memory as one of its own inputs -- an undefined, not reliably
 * reproducible checksum value, and (since the same stack slot can
 * carry sensitive leftover bytes from prior calls) a data-dependent
 * value baked into every outgoing raw ping packet's header for as
 * long as it wasn't yet overwritten by the (also-uninitialized-input)
 * result. Fixed by explicitly zeroing the field first:
 * `ip->ip_sum = 0;` before the raw_checksum() call.
 */
#include <string.h>
#include <stdint.h>
#include <stdio.h>

struct in_addr_stub
{
	uint32_t s_addr;
};

struct ip_stub
{
	unsigned char ip_v_hl; /* version+ihl packed, unused by this repro */
	unsigned char ip_tos;
	uint16_t ip_len;
	uint16_t ip_id;
	uint16_t ip_off;
	unsigned char ip_ttl;
	unsigned char ip_p;
	uint16_t ip_sum;
	struct in_addr_stub ip_src;
	struct in_addr_stub ip_dst;
};

static unsigned short raw_checksum(unsigned char *buffer, int len)
{
	unsigned long sum = 0;
	while (len > 1) {
		sum += *buffer << 8;
		buffer++;
		sum += *buffer;
		buffer++;
		len -= 2;
	}
	if (len) {
		sum += *buffer << 8;
	}
	sum = (sum >> 16) + (sum & 0xffff);
	sum = (sum >> 16) + (sum);
	return (unsigned short)~sum;
}

/* Leaves stack garbage behind in the same stack region send_raw()'s
 * `packet` buffer will later reuse, standing in for whatever prior
 * calls left on the stack in the real process. */
static void poison_stack(void)
{
	unsigned char junk[64];
	memset(junk, 0xAB, sizeof(junk));
}

/* --- BEFORE (vulnerable) snippet begins --- */
static unsigned short send_raw_build_checksum(
		uint32_t s_ip, uint32_t d_ip, int buf_len)
{
	unsigned char packet[50]; /* never memset/zeroed */
	struct ip_stub *ip = (struct ip_stub *)packet;
	int len = (int)sizeof(struct ip_stub) + buf_len;

	ip->ip_tos = 0;
	ip->ip_len = (uint16_t)len;
	ip->ip_id = 23;
	ip->ip_off = 0;
	ip->ip_ttl = 69;
	ip->ip_p = 17;
	/* CWE-457: ip->ip_sum is never assigned here before being read by
	 * raw_checksum() below -- it still holds whatever bytes were on
	 * the stack at this address. */
	ip->ip_src.s_addr = s_ip;
	ip->ip_dst.s_addr = d_ip;

	ip->ip_sum = raw_checksum((unsigned char *)ip, sizeof(struct ip_stub));
	return ip->ip_sum;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	unsigned short cs1, cs2;

	poison_stack();
	cs1 = send_raw_build_checksum(0x0100007f, 0x0200007f, 8);

	poison_stack(); /* leaves different-looking garbage the second time */
	cs2 = send_raw_build_checksum(0x0100007f, 0x0200007f, 8);

	/* Same logical header fields, same payload length -- the checksum
	 * computed over an uninitialized ip_sum should be deterministic
	 * given identical inputs, but here it is influenced by whatever
	 * uninitialized stack bytes preceded each call. */
	printf("checksum run 1: 0x%04x, run 2: 0x%04x\n", cs1, cs2);
	return 0;
}
