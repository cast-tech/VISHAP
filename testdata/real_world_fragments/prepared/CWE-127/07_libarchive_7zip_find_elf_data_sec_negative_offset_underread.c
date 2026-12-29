/*
 * Repo: libarchive/libarchive
 * Commit: 24cb0b588f8ddf5120c540f90680ab60f999f2a8
 *   ("7zip: Fix SEGV in check_7zip_header_in_sfx via ELF offset
 *   validation")
 * CVE: none (OSS-Fuzz issue 470963352)
 * Original file: libarchive/archive_read_support_format_7zip.c
 * Original functions: find_elf_data_sec(), archive_read_format_7zip_bid()
 *   (constructs `p = buff + offset`), check_7zip_header_in_sfx()
 *   (dereferences `p`)
 * Bug: when probing whether a self-extracting archive is an ELF binary
 *   with an embedded 7-Zip payload, `find_elf_data_sec()` reads a
 *   64-bit ELF section-header field straight from the (untrusted) file
 *   data and stores it into `min_addr`, declared as `ssize_t`:
 *
 *       min_addr = (*dec64)(h + sec_tbl_offset + 0x18);
 *   -- a uint64_t value truncated into a signed ssize_t.
 *
 *   For a crafted ELF section offset exceeding `SSIZE_MAX`, casting it
 *   to the signed `ssize_t` produces a NEGATIVE value. The caller then
 *   computes `p = buff + offset` using that negative `min_addr`-derived
 *   offset, so `p` ends up pointing BEFORE the start of the `buff`
 *   read-ahead buffer. `check_7zip_header_in_sfx(p)` and its caller then
 *   dereference `p` (`p[5]`, `memcmp(p, ..., 6)`, `crc32(0, p + 12,
 *   20)`, ...) -- reading memory before the buffer's allocation,
 *   crashing the process (SIGSEGV) on a crafted self-extracting archive.
 *   Fixed by reading the offset into a `uint64_t`, validating it does
 *   not exceed `SSIZE_MAX` before ever casting it to `ssize_t`, and
 *   otherwise falling back to the safe default `SFX_MIN_ADDR`.
 * Fragment note: ELF section-table parsing collapsed to the one field
 *   that matters; `check_7zip_header_in_sfx()` reduced to the specific
 *   dereference of `p` that crashes, matching the real function's
 *   first access.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#define SFX_MIN_ADDR 0x40

/*
 * Models find_elf_data_sec()'s section-offset extraction: reads a
 * 64-bit field from crafted ELF section-header bytes and casts it to
 * ssize_t with no range check.
 */
static ssize_t find_elf_data_sec(const unsigned char *elf_section_field)
{
    uint64_t sel_offset;
    memcpy(&sel_offset, elf_section_field, sizeof(sel_offset));

    /* --- BEFORE (vulnerable) snippet begins --- */
    ssize_t min_addr = (ssize_t) sel_offset; /* negative when
                                                 sel_offset > SSIZE_MAX */
    /* --- BEFORE (vulnerable) snippet ends --- */

    return min_addr;
}

/* Models check_7zip_header_in_sfx()'s first dereference of `p`. */
static int check_7zip_header_in_sfx(const char *p)
{
    return (unsigned char) p[5]; /* reads p[5]: OOB read when p points
                                     before the buffer's start */
}

int main(void)
{
    char buff[4096] = { 0 };

    /* Crafted ELF section offset field: 0x8000000000000000 (2^63),
       which exceeds SSIZE_MAX and becomes a large negative value when
       cast to ssize_t. */
    unsigned char crafted_field[8] = { 0, 0, 0, 0, 0, 0, 0, 0x80 };

    ssize_t min_addr = find_elf_data_sec(crafted_field);
    ssize_t offset = min_addr; /* strongly negative */

    /* --- BEFORE (vulnerable) snippet begins --- */
    const char *p = buff + offset; /* points far before buff's start */
    int marker = check_7zip_header_in_sfx(p); /* out-of-bounds read */
    /* --- BEFORE (vulnerable) snippet ends --- */

    printf("marker=%d\n", marker);
    return 0;
}
