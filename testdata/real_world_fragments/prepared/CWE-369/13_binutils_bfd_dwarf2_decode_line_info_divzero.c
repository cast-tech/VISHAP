/*
 * Repo: bminor/binutils-gdb (GNU Binutils/GDB, `bfd` library)
 * Commit: d8010d3e75ec7194a4703774090b27486b742d48
 *   ("PR22186, divide-by-zero in decode_line_info")
 * CVE: CVE-2017-15025
 * Original file: bfd/dwarf2.c
 * Original function: decode_line_info()
 * Bug: while interpreting a DWARF line-number program (parsed from a
 *   crafted ELF/object file, e.g. by objdump, readelf, ld, or gdb
 *   linking against libbfd), the DW_LNS_const_add_pc opcode handler
 *   computes an address delta as
 *   `(255 - lh.opcode_base) / lh.line_range`. `lh.line_range` is a
 *   field taken directly from the untrusted line-number-program header
 *   with no validation that it is non-zero. A crafted object file with
 *   `line_range == 0` in its DWARF header triggers a division by zero,
 *   crashing any tool that parses its debug info. Fixed by checking
 *   `lh.line_range == 0` and bailing out (`goto line_fail`) before the
 *   division.
 * Fragment note: `struct line_head`/`comp_unit` reduced to the one
 *   field that matters; the surrounding opcode-dispatch loop is
 *   simplified to a single call representing the DW_LNS_const_add_pc
 *   case, matching the real switch-statement arm that was patched.
 */
#include <stdio.h>
#include <stdint.h>

/* Fields of the DWARF line-number program header relevant here, taken
   directly from the (untrusted) object file being parsed. */
typedef struct {
    uint8_t opcode_base;
    uint8_t line_range; /* attacker-controlled; can legitimately be 0
                            in a malformed file */
    uint8_t maximum_ops_per_insn;
} line_header;

typedef struct {
    unsigned long address;
    unsigned minimum_instruction_length;
} line_state;

/*
 * Models the DW_LNS_const_add_pc opcode handler inside
 * decode_line_info()'s per-opcode switch statement.
 */
static void handle_const_add_pc(line_state *state, const line_header *lh)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (lh->maximum_ops_per_insn == 1)
        state->address +=
            state->minimum_instruction_length *
            ((255 - lh->opcode_base) / lh->line_range); /* divide by
                                                             zero when
                                                             line_range
                                                             == 0 */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* Crafted DWARF line-number-program header with line_range == 0,
       as found in the PR22186 reproducer ELF file. */
    line_header lh = { .opcode_base = 13, .line_range = 0,
                        .maximum_ops_per_insn = 1 };
    line_state state = { .address = 0, .minimum_instruction_length = 1 };

    handle_const_add_pc(&state, &lh);

    printf("address=%lu\n", state.address);
    return 0;
}
