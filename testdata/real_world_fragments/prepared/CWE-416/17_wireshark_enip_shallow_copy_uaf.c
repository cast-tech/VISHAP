/*
 * Repo: wireshark/wireshark
 * Commit: 1c66174ec7aa19e2ddc79178cf59f15a654fc4fe (cherry-pick of
 * 177962a5b4a05759b40fb6fc07a4a6eec306a9bf)
 * CVE: CVE-2019-5721
 * Original file: epan/dissectors/packet-enip.c
 * Original function: enip_open_cip_connection()
 *
 * Bug: enip_open_cip_connection() stores the source/destination addresses
 * of the current packet into a long-lived per-connection struct
 * (connInfo->O2T.ipaddress / connInfo->T2O.ipaddress) that is kept across
 * many subsequent packets. The vulnerable code used
 * copy_address_shallow(), which only copies the address_t header and
 * keeps pointing at pinfo->src.data / pinfo->dst.data -- memory that is
 * only valid for the lifetime of the *current* packet (allocated from a
 * packet-scoped/ephemeral pool). Once dissection of that packet finishes
 * and the packet-scoped pool is freed/reused, connInfo->O2T.ipaddress
 * (read while dissecting a later packet on the same CIP connection) is a
 * dangling pointer into freed memory -- a use-after-free reachable from a
 * crafted ENIP/CIP capture.
 */
#include <string.h>
#include <stdlib.h>

typedef struct {
    const unsigned char *data; /* not owned; lifetime depends on the pool it came from */
    int len;
} address_t;

typedef struct {
    address_t ipaddress;
} conn_dir_info_t;

typedef struct {
    conn_dir_info_t O2T;
    conn_dir_info_t T2O;
} cip_conn_info_t;

typedef struct {
    address_t src;
    address_t dst;
} packet_info_stub;

/* real code: copy_address_shallow() just copies the struct fields
   (including the raw `data` pointer), it does NOT duplicate the bytes
   `data` points to */
static void copy_address_shallow_stub(address_t *dst, const address_t *src)
{
    *dst = *src; /* shallow: dst->data now aliases src->data's storage */
}

/* simulates the packet-scoped allocator: memory handed out here is only
   valid until the current packet's dissection completes, at which point
   the pool is reset/reused for the next packet */
static unsigned char packet_scope_buf[16];

static void dissect_one_packet_stub(cip_conn_info_t *connInfo, int is_new_connection)
{
    packet_info_stub pinfo;
    pinfo.src.data = packet_scope_buf; /* lives only for this packet */
    pinfo.src.len = 4;

    if(is_new_connection) {
        /* --- BEFORE (vulnerable) snippet begins --- */
        copy_address_shallow_stub(&connInfo->O2T.ipaddress, &pinfo.src);
        /* BUG: connInfo persists across packets, but ipaddress.data still
           points into this packet's ephemeral packet_scope_buf */
        /* --- BEFORE (vulnerable) snippet ends --- */
    }

    /* packet_scope_buf is conceptually freed/reused for the next packet
       once dissection of this packet returns (modeled by clobbering it) */
    memset(packet_scope_buf, 0xAA, sizeof(packet_scope_buf));
}

static int use_stored_address_on_later_packet(cip_conn_info_t *connInfo)
{
    /* UAF: connInfo->O2T.ipaddress.data may point at a packet-scoped
       buffer that was reused/invalidated by an earlier packet's cleanup */
    return connInfo->O2T.ipaddress.data[0];
}

int process_cip_connection(void)
{
    cip_conn_info_t connInfo;
    memset(&connInfo, 0, sizeof(connInfo));

    dissect_one_packet_stub(&connInfo, 1);   /* connection-open packet */
    dissect_one_packet_stub(&connInfo, 0);   /* a later, unrelated packet */

    return use_stored_address_on_later_packet(&connInfo);
}
