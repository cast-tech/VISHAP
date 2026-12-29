/*
 * Repo: cmake
 * Commit: 82cdb26c93b595e3791818cc8f24dfc6935eb8a8
 * CVE: none
 * Original file: Source/cmProjectCommand.cxx
 * Original function: cmProjectCommand() (CMP0096 OLD/WARN legacy path)
 *
 * Bug: `std::numeric_limits<unsigned>::digits10` is 9 for a 32-bit
 * unsigned, but an unsigned can hold values with up to 10 decimal digits
 * (e.g. 4294967295), plus a NUL terminator is needed. The stack array `vb`
 * rows are sized as exactly `digits10`, two bytes too small, so sprintf()
 * of the maximum representable version component overflows the row.
 */
#include <climits>
#include <cstdio>
#include <limits>

#define MAX_VERSION_COMPONENTS 4

static void FormatVersionComponentsOld(unsigned const v[MAX_VERSION_COMPONENTS])
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  char vb[MAX_VERSION_COMPONENTS][std::numeric_limits<unsigned>::digits10];
  for (int i = 0; i < MAX_VERSION_COMPONENTS; ++i) {
    std::sprintf(vb[i], "%u", v[i]); /* up to "4294967295\0" = 11 bytes */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
  (void)vb;
}

int reproduce_bug(void)
{
  unsigned v[MAX_VERSION_COMPONENTS] = { UINT_MAX, 0, 0, 0 };
  FormatVersionComponentsOld(v);
  return 0;
}
