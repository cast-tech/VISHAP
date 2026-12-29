/*
 * Repo: cmake
 * Commit: c27553afb2013d83b90a71ca7940643da01b20d4
 * CVE: none
 * Original file: Source/CTest/cmCTestBuildHandler.cxx
 * Original function: cmCTestBuildHandler::RunMakeCommand()
 *
 * Bug: a synthesized build error/warning entry sets LogLine and Text but
 * never sets LineNumber, which is later formatted into the CTest XML
 * report -- reading indeterminate memory.
 */
#include <string>

struct BuildErrorWarning
{
  int LineNumber; /* no default member initializer */
  int LogLine;
  std::string Text;
};

static BuildErrorWarning MakeNonZeroReturnWarningOld(std::string const& cmd)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  BuildErrorWarning errorwarning;
  errorwarning.LogLine = 1; /* LineNumber never set */
  errorwarning.Text = "*** WARNING non-zero return value in ctest from: " + cmd;
  return errorwarning;
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  BuildErrorWarning w = MakeNonZeroReturnWarningOld("make");
  /* w.LineNumber is read here (e.g. formatted into an XML report) despite
     never having been assigned. */
  int reportedLine = w.LineNumber;
  return reportedLine;
}
