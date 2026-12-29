/*
 * Repo: cmake
 * Commit: 407ff47eca85c6d73c9cefee0d1b0afef41e0b19
 * CVE: none
 * Original file: Source/cmTarget.cxx
 * Original function: cmTarget::SetProperty()
 *
 * Bug: SourceEntries is a vector of owning raw pointers to heap-allocated
 * SourceEntry objects. Clearing the property called .clear() on the
 * vector alone, dropping the pointers without deleting the objects they
 * pointed to.
 */
#include <string>
#include <vector>

struct SourceEntry
{
  std::string Value;
};

struct TargetInternals
{
  std::vector<SourceEntry*> SourceEntries;
};

struct cmTargetLike
{
  TargetInternals* Internal;

  void SetSourcesProperty(std::string const& value)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    this->Internal->SourceEntries.clear(); /* leaks the pointed-to objects */
    this->Internal->SourceEntries.push_back(new SourceEntry{ value });
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  TargetInternals internals;
  internals.SourceEntries.push_back(new SourceEntry{ "a.cpp" });
  internals.SourceEntries.push_back(new SourceEntry{ "b.cpp" });

  cmTargetLike target{ &internals };
  target.SetSourcesProperty("c.cpp"); /* leaks a.cpp's and b.cpp's SourceEntry */

  for (auto* e : internals.SourceEntries) {
    delete e;
  }
  return 0;
}
