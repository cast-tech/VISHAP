/*
 * Repo: cmake
 * Commit: 2c300a4c0a245137693d8946a4d5ecb8685f46be
 * CVE: none
 * Original file: Source/cmDependsCompiler.cxx
 * Original function: cmDependsCompiler::CheckDependencies()
 *
 * Bug: cmReadGccDepfile() returns an engaged-but-empty optional for a
 * gcc-style dep file listing no dependencies. The call site only checked
 * "!deps" (parse failure), not emptiness, so code that unconditionally
 * reads entry.rules.front() / indexes the (empty) vector runs on an empty
 * container.
 */
#include <optional>
#include <string>
#include <vector>

struct GccDepfileEntry
{
  std::vector<std::string> rules;
  std::vector<std::string> paths;
};
using cmGccDepfileContent = std::vector<GccDepfileEntry>;

/* Stand-in: in the real code this parses a gcc -MMD style dep file. For an
   existing-but-dependency-free file it legitimately returns an engaged
   optional wrapping an empty vector. */
static std::optional<cmGccDepfileContent> cmReadGccDepfile(bool emptyFile)
{
  if (emptyFile) {
    return cmGccDepfileContent{}; /* engaged, but empty */
  }
  return std::nullopt; /* real parse failure */
}

static void CheckDependenciesCustomFormat(bool depFileHasNoEntries)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::optional<cmGccDepfileContent> deps =
    cmReadGccDepfile(depFileHasNoEntries);
  if (!deps) {
    return;
  }
  for (auto& entry : *deps) {
    /* front() below reads past the end when `entry.rules` is empty for a
       zero-dependency depfile, matching the real overread. */
    std::string const& first = entry.rules.front();
    (void)first;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  CheckDependenciesCustomFormat(/*depFileHasNoEntries=*/true);
  return 0;
}
