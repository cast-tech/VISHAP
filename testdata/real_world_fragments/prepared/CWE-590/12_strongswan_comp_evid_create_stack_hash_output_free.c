/*
 * Repo: strongswan/strongswan
 * Commit: 10210cc6e9fe1ae9f13d3515fcd85b8c53b443a9 ("Fixed freeing
 * invalid memory issue")
 * CVE: none (2011 internal fix, pre-dates this component's CVE
 * tracking)
 * Original files: src/libimcv/plugins/imc_attestation/imc_attestation.c
 *                  (TNC_IMC_ReceiveMessage, PTS_FUNC_COMP_NAME_BIOS case)
 *                  src/libpts/tcg/tcg_pts_attr_simple_comp_evid.c
 *                  (tcg_pts_attr_simple_comp_evid_create(), destroy())
 *
 * Bug: TNC_IMC_ReceiveMessage() builds a BIOS measurement on the
 * STACK:
 *
 *     u_char hash_output[HASH_SIZE_SHA384];
 *     ...
 *     params.measurement = chunk_create(hash_output,
 *                                        hasher->get_hash_size(hasher));
 *     ...
 *     attr = tcg_pts_attr_simple_comp_evid_create(params);
 *
 * `chunk_create()` just wraps the pointer/length pair -- it does not
 * copy. `tcg_pts_attr_simple_comp_evid_create()` then stored the
 * chunk_t fields from `params` DIRECTLY into the new heap object's
 * struct, byte for byte, with no `chunk_clone()`:
 *
 *     .measurement = params.measurement,   (just a pointer copy)
 *
 * so `this->measurement.ptr` now equals the ADDRESS OF THE CALLER'S
 * STACK ARRAY `hash_output`, not a heap allocation. The object is
 * then queued (`evidences->insert_last()`) and its `destroy()` method
 * runs later, well after `TNC_IMC_ReceiveMessage()`'s stack frame
 * (and `hash_output`'s storage) is gone:
 *
 *     free(this->measurement.ptr);   -- CWE-590: frees a stack address
 *
 * The same pattern applied to `policy_uri`, `pcr_before`, `pcr_after`
 * and (on one path) `measurement_time`. Fixed by having
 * `tcg_pts_attr_simple_comp_evid_create()` deep-copy every chunk with
 * `chunk_clone()` before storing it, so `destroy()` only ever frees
 * memory the object itself owns.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "attempting free on address which was not
 * malloc()-ed ... is located in stack of thread ... in
 * build_bios_evidence" at the `free(this->measurement.ptr)` call in
 * comp_evid_destroy(), exactly matching the real bug's mechanism.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HASH_SIZE_SHA384 48

/* Simplified stand-in for strongSwan's chunk_t (a pointer+length
 * pair that does NOT own its memory unless explicitly cloned). */
typedef struct {
    unsigned char *ptr;
    size_t len;
} chunk_t;

static chunk_t chunk_create(unsigned char *buf, size_t len)
{
    chunk_t c = { buf, len };
    return c;
}

static chunk_t chunk_clone(chunk_t c)
{
    chunk_t out = { NULL, c.len };
    if (c.len) {
        out.ptr = malloc(c.len);
        memcpy(out.ptr, c.ptr, c.len);
    }
    return out;
}

/* Simplified stand-in for tcg_pts_attr_simple_comp_evid_params_t
 * (src/libpts/tcg/tcg_pts_attr_simple_comp_evid.h) */
typedef struct {
    chunk_t measurement_time;
    chunk_t measurement;
} comp_evid_params_t;

/* Simplified stand-in for the private tcg_pts_attr_simple_comp_evid_t
 * object (src/libpts/tcg/tcg_pts_attr_simple_comp_evid.c) */
typedef struct {
    chunk_t measurement_time;
    chunk_t measurement;
} comp_evid_t;

/* --- BEFORE (vulnerable) snippet begins: tcg_pts_attr_simple_comp_evid.c --- */
static comp_evid_t *comp_evid_create(comp_evid_params_t params)
{
    comp_evid_t *this = malloc(sizeof(*this));

    /* CWE-590 root cause: stores the caller's chunk_t fields
     * verbatim -- no chunk_clone() -- so this->measurement.ptr can
     * alias a STACK buffer the caller only guaranteed valid for the
     * duration of its own call. */
    this->measurement_time = params.measurement_time;
    this->measurement = params.measurement;

    return this;
}

static void comp_evid_destroy(comp_evid_t *this)
{
    free(this->measurement_time.ptr);
    free(this->measurement.ptr); /* CWE-590: frees a stack address */
    free(this);
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* Stand-in for the BIOS-measurement case inside
 * TNC_IMC_ReceiveMessage()'s PTS_FUNC_COMP_NAME_BIOS branch. Builds
 * the evidence object entirely from local/stack storage, exactly as
 * the real function does, and returns it the way it would be queued
 * onto `evidences` for later, asynchronous destruction. */
static comp_evid_t *build_bios_evidence(void)
{
    unsigned char hash_output[HASH_SIZE_SHA384]; /* stack buffer */
    memset(hash_output, 0x42, sizeof(hash_output));

    comp_evid_params_t params;
    params.measurement_time = chunk_clone(chunk_create((unsigned char *) "0000-00-00T00:00:00Z", 20));
    params.measurement = chunk_create(hash_output, sizeof(hash_output));

    return comp_evid_create(params);
}

int main(void)
{
    comp_evid_t *attr = build_bios_evidence();

    printf("evidence measurement len=%zu\n", attr->measurement.len);

    /* Runs long after build_bios_evidence()'s stack frame (and
     * hash_output's storage) is gone -- attr->measurement.ptr is a
     * dangling, non-heap address. */
    comp_evid_destroy(attr);

    return 0;
}
