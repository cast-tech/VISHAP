/*
 * Repo: cmake
 * Commit: 76f4fc7dd0d4fcd50368d725358960cf6accc57e
 * CVE: none
 * Original file: Source/cmGeneratorTarget_Options.cxx
 * Original function: cmGeneratorTarget::ResolveLinkerWrapper()
 *
 * Bug: for an empty "LINKER:" prefix (options ends up empty), the
 * recomputed iterator position after erase/insert bookkeeping
 * (`index + options.size() - 1`) lands one element before where it should,
 * and the loop's implicit ++entry can then walk the iterator past end().
 */
#include <string>
#include <vector>

struct BTStr
{
  std::string Value;
};

static std::vector<std::string> SplitLinkerOptions(std::string const& value)
{
  /* Real code parses "LINKER:a,b,c" into {"a","b","c"}; an empty prefix
     "LINKER:" yields an empty vector, matching the real failure mode. */
  std::vector<std::string> options;
  std::string rest = value.substr(std::string("LINKER:").size());
  if (!rest.empty()) {
    options.push_back(rest);
  }
  return options;
}

static std::vector<BTStr>& ResolveLinkerWrapperOld(std::vector<BTStr>& result)
{
  std::string const LINKER = "LINKER:";

  /* --- BEFORE (vulnerable) snippet begins --- */
  for (auto entry = result.begin(); entry != result.end(); ++entry) {
    if (entry->Value.compare(0, LINKER.length(), LINKER) != 0) {
      continue;
    }

    long index = entry - result.begin();
    std::vector<std::string> options = SplitLinkerOptions(entry->Value);
    entry = result.erase(entry);

    result.insert(entry, options.begin(), options.end());
    /* When options is empty, this computes an index one before intended;
       the loop's implicit ++entry can then walk past result.end(). */
    entry = result.begin() + (index + (long)options.size() - 1);
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  return result;
}

int reproduce_bug(void)
{
  std::vector<BTStr> opts = { { "LINKER:" } }; /* empty prefix, no options */
  ResolveLinkerWrapperOld(opts);
  return 0;
}
