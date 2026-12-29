/*
 * Repo: cmake
 * Commit: 75e3e0d3dcd7d17a45e2d00148b496013423d210
 * CVE: none
 * Original file: Source/cmVariableWatch.cxx
 * Original function: cmVariableWatch::AddWatch()
 *
 * Bug: `p` is allocated with `new` and stays an unowned raw pointer for the
 * whole function body; ownership is only transferred via push_back() at
 * the very end. Any early `return false;` in between (e.g. a lookup
 * failure) leaks the just-allocated Pair.
 */
#include <map>
#include <string>
#include <vector>

struct Pair
{
  void* Method = nullptr;
  void* ClientData = nullptr;
};

using VectorOfPairs = std::vector<Pair*>;

struct cmVariableWatchLike
{
  std::map<std::string, VectorOfPairs> WatchMap;

  /* Simulates a lookup/validation step that can fail independently of
     allocation, mirroring the real function's structure. */
  bool VariableNameIsValid(std::string const& variable)
  {
    return !variable.empty();
  }

  bool AddWatch(std::string const& variable, void* method, void* client_data)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    Pair* p = new Pair;
    p->Method = method;
    p->ClientData = client_data;

    if (!this->VariableNameIsValid(variable)) {
      return false; /* leaks `p` */
    }

    VectorOfPairs* vp = &this->WatchMap[variable];
    vp->push_back(p);
    return true;
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  cmVariableWatchLike watch;
  watch.AddWatch("", nullptr, nullptr); /* invalid name: leaks the new Pair */
  return 0;
}
