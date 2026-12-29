/*
 * Repo: cmake
 * Commit: 0fbc300bec53e695ac807f30807059a50d1865e7
 * CVE: none
 * Original file: Source/cmComputeLinkInformation.cxx
 * Original function: cmComputeLinkInformation::AddUserItem()
 *
 * Bug: ResolveLinkerWrapper() can return an empty vector on certain
 * malformed "LINKER:" prefixed link items (an error case). The caller
 * unconditionally called .front() on the result right afterwards.
 */
#include <string>
#include <vector>

struct BTString
{
  std::string Value;
};

/* Stand-in for cmGeneratorTarget::ResolveLinkerWrapper(): on a malformed
   "LINKER:" item (e.g. "LINKER:" with nothing after the prefix) the real
   function can return the vector empty. */
static void ResolveLinkerWrapper(std::vector<BTString>& linkerFlag,
                                 bool malformed)
{
  if (malformed) {
    linkerFlag.clear();
  }
}

struct LinkEntry
{
  BTString Item;
};

static BTString AddUserItem(LinkEntry const& entry, bool malformedLinkerPrefix)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::vector<BTString> linkerFlag{ 1, entry.Item };
  ResolveLinkerWrapper(linkerFlag, malformedLinkerPrefix);
  BTString added = linkerFlag.front(); /* overread when linkerFlag is empty */
  /* --- BEFORE (vulnerable) snippet ends --- */
  return added;
}

int reproduce_bug(void)
{
  LinkEntry entry{ { "LINKER:" } };
  AddUserItem(entry, /*malformedLinkerPrefix=*/true);
  return 0;
}
