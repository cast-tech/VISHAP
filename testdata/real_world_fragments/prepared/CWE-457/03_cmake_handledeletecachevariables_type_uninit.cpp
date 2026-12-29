/*
 * Repo: cmake
 * Commit: e4e85c5b2d666165bb5dad4e01a78ef72dcb1481
 * CVE: none
 * Original file: Source/cmake.cxx
 * Original function: cmake::HandleDeleteCacheVariables()
 *
 * Bug: when a cache variable had no existing value, the branch that would
 * set save.type from the cache's TYPE property was skipped entirely,
 * leaving save.type (an enum, effectively an int) uninitialized. Later
 * code reads save.type unconditionally to decide how to restore the entry.
 */
#include <optional>
#include <string>
#include <vector>

enum class CacheEntryType
{
  BOOL,
  STRING,
  UNINITIALIZED
};

struct SavedCacheEntry
{
  std::string key;
  std::string help;
  CacheEntryType type; /* no default member initializer */
};

struct CacheLike
{
  std::optional<std::string> GetCacheEntryProperty(std::string const&,
                                                    std::string const&) const
  {
    return std::nullopt; /* simulate: no existing value for this key */
  }
  std::optional<CacheEntryType> GetCacheEntryType(std::string const&) const
  {
    return std::nullopt;
  }
};

static std::vector<SavedCacheEntry> HandleDeleteCacheVariablesOld(
  CacheLike const& state, std::vector<std::string> const& keys)
{
  std::vector<SavedCacheEntry> saved;

  for (auto const& key : keys) {
    SavedCacheEntry save;
    save.key = key;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (auto type = state.GetCacheEntryType(key)) {
      save.type = *type;
      if (auto help = state.GetCacheEntryProperty(key, "HELPSTRING")) {
        save.help = *help;
      }
    }
    /* (no else branch: save.type is left uninitialized when there was no
       existing value) */
    saved.push_back(std::move(save));
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
  return saved;
}

int reproduce_bug(void)
{
  CacheLike state;
  std::vector<SavedCacheEntry> saved =
    HandleDeleteCacheVariablesOld(state, { "MY_VAR" });
  /* saved[0].type is read here as a real enum value, but was never set */
  if (saved[0].type == CacheEntryType::UNINITIALIZED) {
    return 1;
  }
  return 0;
}
