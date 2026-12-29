/*
 * Repo: CZ-NIC/knot
 * Commit: b2379b0ee0eef9cce6fb54ad2764e5c1e8855c8f ("Disabled
 * rdata_deep_free test - would be trying to free stack pointers.
 * (fill_rdata does this, unfortunatelly) Refs #208")
 * CVE: none
 * Original files: src/dnslib/rdata.c (dnslib_rdata_deep_free()),
 * src/tests/dnslib/dnslib_rdata_tests.c (fill_rdata(),
 * test_rdata_deep_free())
 * Original functions: dnslib_rdata_deep_free(), fill_rdata()
 *
 * Bug: dnslib_rdata_deep_free() unconditionally calls free() on every
 * non-domain-name RDATA item's `raw_data` pointer:
 *     free((*rdata)->items[i].raw_data);
 * This is correct ONLY if every `raw_data` pointer was itself obtained
 * from malloc(). The project's own unit test, test_rdata_deep_free(),
 * builds its RDATA items with fill_rdata(), which sets
 * `items[i].raw_data = pos;` where `pos` walks across a caller-owned
 * `uint8_t data[DNSLIB_MAX_RDATA_WIRE_SIZE];` buffer that is declared
 * as a local (STACK) array in the test function -- never malloc()'d.
 * Calling dnslib_rdata_deep_free() on such an rdata_t therefore calls
 * free() on addresses that point into the test function's own stack
 * frame: a direct CWE-590 violation (freeing memory not allocated on
 * the heap), confirmed verbatim by the upstream commit message itself
 * ("would be trying to free stack pointers"). Rather than fixing
 * fill_rdata()/dnslib_rdata_deep_free() to agree on ownership, the
 * project's short-term fix simply disabled the test
 * (`return 1;` inserted before the body of test_rdata_deep_free());
 * the underlying free()-of-stack-memory mechanism this fragment models
 * is exactly what that disabled test would have exercised on every
 * malloc()-free RDATA item.
 */
#include <stdint.h>
#include <stdlib.h>
#include <assert.h>

#define DNSLIB_MAX_RDATA_WIRE_SIZE 65535
#define ITEM_COUNT 2

typedef struct {
    uint8_t *raw_data; /* assumed by dnslib_rdata_deep_free() to always
                         * be a malloc()'d pointer -- fill_rdata() below
                         * breaks that assumption. */
} dnslib_rdata_item_t;

typedef struct {
    dnslib_rdata_item_t *items;
    int count;
} dnslib_rdata_t;

static dnslib_rdata_t *dnslib_rdata_new(void)
{
    dnslib_rdata_t *r = malloc(sizeof(dnslib_rdata_t));
    assert(r != NULL);
    r->items = NULL;
    r->count = 0;
    return r;
}

/* --- BEFORE (vulnerable) snippet begins: src/dnslib/rdata.c --- */
static void dnslib_rdata_deep_free(dnslib_rdata_t **rdata)
{
    if (rdata == NULL || *rdata == NULL) {
        return;
    }

    for (int i = 0; i < (*rdata)->count; i++) {
        /* CWE-590: `raw_data` may point into a caller's stack frame
         * (see fill_rdata() below) rather than a heap allocation. */
        free((*rdata)->items[i].raw_data);
    }

    if ((*rdata)->items) {
        free((*rdata)->items);
    }
    free(*rdata);
    *rdata = NULL;
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* --- test helper: src/tests/dnslib/dnslib_rdata_tests.c --- */
static void fill_rdata(uint8_t *data, dnslib_rdata_t *rdata)
{
    rdata->items = malloc(ITEM_COUNT * sizeof(dnslib_rdata_item_t));
    assert(rdata->items != NULL);
    rdata->count = ITEM_COUNT;

    uint8_t *pos = data;
    for (int i = 0; i < ITEM_COUNT; ++i) {
        /* `pos` walks across the CALLER's buffer -- in
         * test_rdata_deep_free() below, that buffer is a stack array,
         * so this stores a stack address into the item, exactly as
         * the real fill_rdata() does for non-domain-name items. */
        rdata->items[i].raw_data = pos;
        pos += 4;
    }
}

static int test_rdata_deep_free(void)
{
    dnslib_rdata_t *tmp_rdata = dnslib_rdata_new();

    /* Stack-allocated wire buffer, exactly as in the real disabled
     * test: `uint8_t data[DNSLIB_MAX_RDATA_WIRE_SIZE];` */
    uint8_t data[DNSLIB_MAX_RDATA_WIRE_SIZE];

    fill_rdata(data, tmp_rdata);

    /* CWE-590: frees pointers that alias the `data` stack array above,
     * which is about to go out of scope anyway -- free() is invoked on
     * non-heap memory. */
    dnslib_rdata_deep_free(&tmp_rdata);

    return tmp_rdata == NULL;
}

int main(void)
{
    return test_rdata_deep_free() ? 0 : 1;
}
