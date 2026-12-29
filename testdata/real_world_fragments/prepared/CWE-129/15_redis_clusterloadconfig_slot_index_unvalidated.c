/*
 * Repo: redis/redis
 * Commit: ffcf7d5ab1e98d84c28af9bea7be76c6737820ad
 *   ("Fix buffer overflows occurring reading redis.conf.")
 * CVE: CVE-2017-15047
 * Original file: src/cluster.c
 * Original function: clusterLoadConfig()
 * Bug: while loading a Redis Cluster `nodes.conf` file, each
 *   "[<slot>-><node-id>]" / "[<slot>-<node-id>]" migrating/importing
 *   slot directive has its slot number parsed with `atoi()` straight
 *   from the config file and used immediately as an index into the
 *   fixed-size `migrating_slots_to[CLUSTER_SLOTS]` /
 *   `importing_slots_from[CLUSTER_SLOTS]` arrays, with NO check that
 *   the parsed value actually lies within `[0, CLUSTER_SLOTS)`:
 *
 *       slot = atoi(argv[j]+1);
 *       ...
 *       if (direction == '>')
 *           server.cluster->migrating_slots_to[slot] = cn;
 *       else
 *           server.cluster->importing_slots_from[slot] = cn;
 *
 *   `atoi()` on a malformed/out-of-range slot token can yield a
 *   negative value or a value far larger than CLUSTER_SLOTS (16384),
 *   so a crafted `nodes.conf` line lets an attacker with the ability to
 *   influence that file write a pointer at an arbitrary offset from
 *   the array -- described by the reporter as usable to write
 *   attacker-influenced data (a cluster node ID) to an arbitrary
 *   process address. Fixed by adding an explicit
 *   `if (slot < 0 || slot >= CLUSTER_SLOTS) goto fmterr;` bounds check
 *   right after parsing (the same fix also adds equivalent checks for
 *   the plain slot-range directive's `start`/`stop`).
 * Fragment note: `clusterLookupNode()`/`createClusterNode()` stubbed to
 *   the minimum needed; the vulnerable write is modeled exactly as in
 *   the real code, indexing a fixed CLUSTER_SLOTS-sized array with the
 *   unvalidated parsed slot number.
 */
#include <stdio.h>
#include <stdlib.h>

#define CLUSTER_SLOTS 16384

typedef struct cluster_node {
    char id[41];
} cluster_node;

static cluster_node *migrating_slots_to[CLUSTER_SLOTS];

static cluster_node *lookup_or_create_node(const char *node_id)
{
    static cluster_node n;
    snprintf(n.id, sizeof(n.id), "%s", node_id);
    return &n;
}

/*
 * Models clusterLoadConfig()'s per-line handling of a
 * "[<slot>-><node-id>]" migrating-slot directive.
 */
static void handle_migrating_slot_directive(const char *slot_token,
                                             const char *node_id)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    int slot = atoi(slot_token); /* attacker-influenced via nodes.conf;
                                     no range check before use as an
                                     array index */
    cluster_node *cn = lookup_or_create_node(node_id);
    migrating_slots_to[slot] = cn; /* OOB write for slot < 0 or
                                       slot >= CLUSTER_SLOTS */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* Crafted nodes.conf line: "[99999999->somenodeid]" -- slot token
       parses to a value far outside [0, CLUSTER_SLOTS). */
    handle_migrating_slot_directive("99999999", "0123456789abcdef0123456789abcdef01234567");
    printf("done\n");
    return 0;
}
