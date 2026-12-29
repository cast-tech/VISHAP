/*
 * Repo: cmake
 * Commit: 747f80fe82b6045fca006ece601b2189bc547aac
 * CVE: none
 * Original file: Source/cmSeparateArgumentsCommand.cxx
 * Original function: cmSeparateArgumentsCommand()
 *
 * Bug: separate_arguments(out UNIX_COMMAND) with no trailing command
 * argument leaves unparsedArguments empty; the code unconditionally called
 * .front() on it right afterwards.
 */
#include <string>
#include <vector>

static bool SeparateArgumentsOld(std::vector<std::string>& unparsedArguments,
                                 std::string& outCommand)
{
  if (unparsedArguments.size() > 1) {
    return false; /* "given unexpected argument(s)" */
  }

  /* --- BEFORE (vulnerable) snippet begins --- */
  std::string& command = unparsedArguments.front(); /* can be empty */

  if (command.empty()) {
    outCommand = command;
    return true;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  outCommand = command;
  return true;
}

int reproduce_bug(void)
{
  std::vector<std::string> unparsedArguments; /* e.g. `separate_arguments(out
                                                  UNIX_COMMAND)` with no
                                                  command text supplied */
  std::string out;
  SeparateArgumentsOld(unparsedArguments, out);
  return 0;
}
