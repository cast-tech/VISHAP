/*
 * Repo: u-boot/u-boot
 * Commit: a345f44a60f57a2741cda9315312d3df28bc22f0 ("ata: ahci:
 * remove bad free"; cherry-picked as fa4ecb5d2b4ae8b5bb19a94cdf4285bf1a6b2f5a
 * for the -next / stable branches)
 * CVE: none
 * Original file: drivers/ata/ahci.c
 * Original function: ahci_port_start()
 *
 * Bug: ahci_port_start() takes the ADDRESS OF AN ARRAY ELEMENT that
 * lives inside the driver's per-controller state struct:
 *
 *     static int ahci_port_start(struct ahci_uc_priv *uc_priv, u8 port)
 *     {
 *         struct ahci_ioports *pp = &(uc_priv->port[port]);
 *         ...
 *         mem = memalign(2048, AHCI_PORT_PRIV_DMA_SZ);
 *         if (!mem) {
 *             free(pp);
 *             printf("%s: No mem for table!\n", __func__);
 *             return -ENOMEM;
 *         }
 *
 * `uc_priv->port` is a fixed-size array MEMBER of `struct
 * ahci_uc_priv`, not a pointer to a separately allocated block; `pp`
 * is simply `&uc_priv->port[port]` -- an address somewhere INSIDE
 * `uc_priv`'s own allocation (or, in u-boot's case, frequently a
 * statically-declared driver-private struct with no allocation at
 * all). When the DMA-aligned `memalign()` call for the port's private
 * area fails, the error path calls `free(pp)` on that array-element
 * address. `pp` was never itself returned by an allocator -- it is,
 * at best, an offset into a larger allocation (or, at worst, a
 * pointer into static/BSS memory) -- so this is a CWE-590 violation
 * of the exact same "offset into a larger allocation" shape as the
 * SumatraPDF `StrVec` arena fragment elsewhere in this corpus, just
 * arising from a plain embedded-array member rather than a bump
 * allocator. The fix is simply to delete the erroneous `free(pp);`
 * call -- `pp`'s storage is owned by (and released along with)
 * `uc_priv`, not individually.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "attempting free on address which was not malloc()-ed",
 * pointing into the middle of the `uc_priv` heap allocation, at the
 * `free(pp);` call below.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AHCI_MAX_PORTS       4
#define AHCI_PORT_PRIV_DMA_SZ 4096

typedef struct {
    void *port_mmio;
} ahci_ioports;

/* Simplified stand-in for struct ahci_uc_priv (drivers/ata/ahci.h):
 * `port` is an embedded ARRAY, not a pointer to a separate
 * allocation. */
typedef struct {
    ahci_ioports port[AHCI_MAX_PORTS];
    unsigned n_ports;
} ahci_uc_priv;

/* Stands in for memalign(2048, AHCI_PORT_PRIV_DMA_SZ) failing, e.g.
 * under memory pressure -- exactly the condition this error path
 * handles in the real driver. */
static void *memalign_stub_failing(size_t align, size_t size)
{
    (void) align;
    (void) size;
    return NULL;
}

/* --- BEFORE (vulnerable) snippet begins: drivers/ata/ahci.c, ahci_port_start() --- */
static int
ahci_port_start(ahci_uc_priv *uc_priv, unsigned char port)
{
    ahci_ioports *pp = &(uc_priv->port[port]); /* address INSIDE uc_priv,
                                                   not its own allocation */
    void *mem;

    mem = memalign_stub_failing(2048, AHCI_PORT_PRIV_DMA_SZ);
    if (!mem) {
        /* CWE-590: pp is an array-element address inside uc_priv's
         * own allocation, not a pointer malloc()/memalign() itself
         * returned. */
        free(pp);
        printf("ahci_port_start: No mem for table!\n");
        return -1; /* -ENOMEM */
    }
    memset(mem, 0, AHCI_PORT_PRIV_DMA_SZ);
    pp->port_mmio = mem;
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    ahci_uc_priv *uc_priv = calloc(1, sizeof(*uc_priv));
    uc_priv->n_ports = AHCI_MAX_PORTS;

    int rc = ahci_port_start(uc_priv, 1);

    printf("ahci_port_start returned %d\n", rc);
    free(uc_priv);
    return 0;
}
