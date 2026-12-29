/*
 * Repo: cmake
 * Commit: f5cd92a82600067835c05c7e82726161a150a50b
 * CVE: none
 * Original file: Source/cmELF.cxx
 * Original function: cmELFInternalImpl<Types>::LoadDynamicSection()
 *
 * Bug: sec.sh_entsize comes directly from the (potentially crafted) ELF
 * file's section header. A dynamic section header with sh_entsize == 0
 * makes `sec.sh_size / sec.sh_entsize` an integer divide by zero.
 */
#include <cstdint>

struct ELF_Shdr
{
  std::uint64_t sh_size;
  std::uint64_t sh_entsize;
};

static int LoadDynamicSectionCount(ELF_Shdr const& sec)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  int n = static_cast<int>(sec.sh_size / sec.sh_entsize); /* divide by zero */
  return n;
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  ELF_Shdr sec{ /*sh_size=*/128, /*sh_entsize=*/0 }; /* crafted ELF binary */
  int n = LoadDynamicSectionCount(sec);
  return n;
}
