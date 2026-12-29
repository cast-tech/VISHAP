/*
 * Repo: cmake
 * Commit: c61040282557ba268e144ffa5e2d1935b5991d8d
 * CVE: none
 * Original file: Source/cmMakefile.cxx
 * Original function: cmMakefile::GetDefinition()
 *
 * Bug: `def` points into an internal vector-backed variable-storage tree.
 * If a variable_watch() callback fires and itself pushes a new scope, the
 * backing vector can reallocate, invalidating `def`. The function still
 * returned the stale `def` afterward.
 */
#include <string>
#include <vector>

struct VarScope
{
  std::string Name;
  std::string Value;
};

struct VariableWatchLike
{
  bool HasWatch = false;
  bool CallbackPushesScope = false;

  /* Returns whether a callback actually ran (mirrors the real fix's
     return-value change). */
  bool VariableAccessed(std::vector<VarScope>& varTree, std::string const& name,
                        std::string const*& def)
  {
    if (!this->HasWatch) {
      return false;
    }
    if (this->CallbackPushesScope) {
      /* Simulates a variable_watch() callback that itself sets a variable,
         causing cmMakefile::VarTree (here: varTree) to grow/reallocate. */
      varTree.push_back(VarScope{ "extra", "value" }); /* may reallocate */
    }
    return true;
  }
};

struct MakefileLike
{
  std::vector<VarScope> VarTree;
  VariableWatchLike Watch;

  std::string const* FindDefinitionPtr(std::string const& name)
  {
    for (auto& scope : this->VarTree) {
      if (scope.Name == name) {
        return &scope.Value; /* pointer into VarTree's storage */
      }
    }
    return nullptr;
  }

  std::string const* GetDefinitionOld(std::string const& name)
  {
    std::string const* def = this->FindDefinitionPtr(name);

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (!this->Watch.HasWatch) {
      return def;
    }
    this->Watch.VariableAccessed(this->VarTree, name, def);
    /* If the callback pushed a new scope above, VarTree may have
       reallocated, and `def` (computed before the callback ran) can now
       point into freed memory. */
    return def; /* use-after-free */
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  MakefileLike mf;
  mf.VarTree.push_back(VarScope{ "myvar", "myvalue" });
  mf.Watch.HasWatch = true;
  mf.Watch.CallbackPushesScope = true;

  std::string const* value = mf.GetDefinitionOld("myvar");
  if (value) {
    /* `value` may now point into a freed/reallocated std::vector buffer */
    std::string copy = *value;
    (void)copy;
  }
  return 0;
}
