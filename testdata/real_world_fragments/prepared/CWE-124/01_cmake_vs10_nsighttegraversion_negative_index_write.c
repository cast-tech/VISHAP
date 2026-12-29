/*
 * Repo: cmake
 * Commit: 1f4aeb1739fb632ab5162a977764b51736728edc
 * CVE: none
 * Original file: Source/cmVisualStudio10TargetGenerator.cxx
 * Original function: cmVisualStudio10TargetGenerator::cmVisualStudio10TargetGenerator()
 *
 * Bug: sscanf() returns the number of successfully matched fields, or a
 * negative value (typically -1) on a matching failure / empty input before
 * any conversion. The loop below uses that return value directly as the
 * starting index of a zero-fill loop over a fixed 4-element array. When the
 * Nsight Tegra version string is empty, sscanf() returns -1, so the loop
 * starts at index -1 and writes NsightTegraVersion[-1] = 0 -- one element
 * before the start of the array.
 */
#include <cstdio>

struct TargetGenerator
{
  unsigned int NsightTegraVersion[4];
};

static void InitNsightTegraVersion(TargetGenerator* self,
                                   char const* versionString)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  for (int i = sscanf(versionString, "%u.%u.%u.%u",
                      &self->NsightTegraVersion[0],
                      &self->NsightTegraVersion[1],
                      &self->NsightTegraVersion[2],
                      &self->NsightTegraVersion[3]);
       i < 4; ++i) {
    self->NsightTegraVersion[i] = 0; /* i can be -1 here: underwrite */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  TargetGenerator gen;
  InitNsightTegraVersion(&gen, ""); /* empty version string: sscanf() == -1 */
  return 0;
}
