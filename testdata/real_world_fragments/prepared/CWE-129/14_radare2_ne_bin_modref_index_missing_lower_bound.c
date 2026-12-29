/*
 * Repo: radareorg/radare2
 * Commit: 2d782cdaa2112c10b8dd5e7a93c134b2ada9c1a6
 *   ("Fix oobread segfaults in the NE bin parser")
 * CVE: CVE-2022-1237
 * Original file: libr/bin/format/ne/ne.c
 * Original function: r_bin_ne_get_relocs()
 * Bug: while parsing relocation entries out of a crafted Windows "New
 *   Executable" (NE) binary, each relocation's `rel.index` field
 *   (module-reference index, read straight from the file) was checked
 *   against only the UPPER bound before being used to index into the
 *   `modref[]` array:
 *
 *       if (rel.index > bin->ne_header->ModRefs) {
 *           name = r_str_newf("UnknownModule%d_%x", ...);
 *       } else {
 *           offset = modref[rel.index - 1] + ...;
 *       }
 *
 *   There was no check that `rel.index >= 1`. A crafted NE relocation
 *   entry with `rel.index == 0` makes `rel.index - 1` evaluate to -1,
 *   reading `modref[-1]` -- out of bounds before the start of the
 *   heap-allocated `modref` array. Fixed by adding a `rel.index < 1`
 *   check alongside the existing upper-bound check.
 * Fragment note: `modref` modeled as a heap array sized by
 *   `ModRefs` (as allocated via `calloc(ModRefs, sizeof(ut16))` in the
 *   real code); relocation-entry parsing reduced to the one field that
 *   drives the bug.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint16_t ut16;

typedef struct {
    int16_t index; /* module-reference index, read from the crafted
                       NE relocation table -- attacker-controlled, can
                       be 0 or negative */
} ne_reloc_entry;

typedef struct {
    ut16 *modref;   /* heap array of ModRefs entries */
    int ModRefs;
} ne_bin_obj;

/*
 * Models r_bin_ne_get_relocs()'s per-relocation module-name resolution.
 */
static const char *resolve_module_name(ne_bin_obj *bin, ne_reloc_entry rel,
                                        int off)
{
    static char buf[64];

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (rel.index > bin->ModRefs) {
        snprintf(buf, sizeof(buf), "UnknownModule%d_%x", rel.index, off);
    } else {
        ut16 offset = bin->modref[rel.index - 1]; /* OOB read: modref[-1]
                                                       when rel.index == 0 */
        snprintf(buf, sizeof(buf), "Module@0x%x", offset);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    return buf;
}

int main(void)
{
    ne_bin_obj bin;
    bin.ModRefs = 4;
    bin.modref = calloc((size_t) bin.ModRefs, sizeof(ut16));
    for (int i = 0; i < bin.ModRefs; i++)
        bin.modref[i] = (ut16) (0x1000 + i);

    /* Crafted NE relocation entry with index == 0. */
    ne_reloc_entry rel = { .index = 0 };

    const char *name = resolve_module_name(&bin, rel, 0x40);
    printf("resolved: %s\n", name);

    free(bin.modref);
    return 0;
}
