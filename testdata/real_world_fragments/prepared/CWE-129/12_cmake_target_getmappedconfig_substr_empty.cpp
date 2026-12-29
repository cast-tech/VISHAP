/*
 * Repo: cmake
 * Commit: 763aa084b03f3381bbec4be9eb9d35af97b165bd
 * CVE: none
 * Original file: Source/cmTarget.cxx
 * Original function: cmTarget::GetMappedConfig()
 *
 * Bug: cm::string_view{ suffix }.substr(1) is used to strip a leading
 * separator. std::string_view::substr(pos) requires pos <= size() and
 * throws std::out_of_range otherwise; when a target has no configuration
 * values, `suffix`/`newSuffix` can be empty, so substr(1) throws.
 */
#include <stdexcept>
#include <string>
#include <string_view>

static std::string_view StripLeadingSeparatorOld(std::string_view suffix)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  return std::string_view{ suffix }.substr(1); /* throws if suffix is empty */
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  std::string_view emptySuffix; /* target with no configuration values */
  std::string_view config = StripLeadingSeparatorOld(emptySuffix); /* throws */
  (void)config;
  return 0;
}
