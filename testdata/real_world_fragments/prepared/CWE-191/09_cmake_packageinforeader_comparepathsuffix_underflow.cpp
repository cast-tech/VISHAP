/*
 * Repo: cmake
 * Commit: 7d2b4df69a7592ee635c50a1946b8b699b473f9d
 * CVE: none
 * Original file: Source/cmPackageInfoReader.cxx
 * Original function: ComparePathSuffix()
 *
 * Bug: path.size() - suffix.size() underflows (both are unsigned
 * size_type) when an attacker-controlled `suffix`, read from a .cps
 * package-description file's `cps_path`, is longer than `path`. The huge
 * underflowed result is then passed as `pos` to path.substr(pos), which
 * throws std::out_of_range because pos > path.size().
 */
#include <stdexcept>
#include <string>

static bool ComparePathSame(std::string const& a, std::string const& b)
{
  return a == b;
}

static bool ComparePathSuffixOld(std::string const& path,
                                 std::string const& suffix)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::string const& tail = path.substr(path.size() - suffix.size());
  return ComparePathSame(tail, suffix);
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  std::string path = "cps"; /* short actual path, from a real file location */
  /* `suffix` comes straight from an attacker-supplied .cps file's
     "cps_path" field and can be made arbitrarily long / longer than
     `path`. */
  std::string suffix(500, 'A');

  bool matched = ComparePathSuffixOld(path, suffix); /* throws std::out_of_range */
  (void)matched;
  return 0;
}
