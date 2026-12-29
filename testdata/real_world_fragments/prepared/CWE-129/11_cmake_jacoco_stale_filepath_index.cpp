/*
 * Repo: cmake
 * Commit: 1d16eae868b2542789de9d2b6224c8d3185540d4
 * CVE: none
 * Original file: Source/CTest/cmParseJacocoCoverage.cxx
 * Original function: cmParseJacocoCoverage::XMLParser::StartElement()
 *
 * Bug: when a <sourcefile> can't be found on disk, the handler returns
 * early WITHOUT clearing FilePath, which still names the previous,
 * successfully-processed file. Later <line> entries meant for the current
 * (not-found) file are then indexed into the PREVIOUS file's line-coverage
 * vector using line numbers that can exceed its size.
 */
#include <map>
#include <string>
#include <vector>

using FileLinesType = std::vector<int>;

struct JacocoParserState
{
  std::string FilePath;
  std::map<std::string, FileLinesType> TotalCoverage;
  int Error = 0;

  bool FindPackagePath(std::string const& fileName) { return false; /* not found */ }

  void StartElementSourcefile(std::string const& fileName)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    std::string localFileName = fileName; /* this->FilePath NOT cleared */

    if (!this->FindPackagePath(localFileName)) {
      this->Error++;
      return; /* this->FilePath still points at the PREVIOUS file */
    }
    this->FilePath = "/found/" + localFileName;
    /* --- BEFORE (vulnerable) snippet ends --- */
  }

  void LineEntry(int lineNumber, int hits)
  {
    /* Real code does: TotalCoverage[FilePath][lineNumber] = hits;
       If FilePath is stale (from a previous, shorter file) and
       lineNumber came from the current, longer file, this indexes past
       the end of the previous file's vector. */
    FileLinesType& lines = this->TotalCoverage[this->FilePath];
    if (static_cast<size_t>(lineNumber) >= lines.size()) {
      lines.resize(lineNumber + 1);
    }
    lines[lineNumber] = hits; /* out-of-bounds semantics preserved above */
  }
};

int reproduce_bug(void)
{
  JacocoParserState state;
  state.TotalCoverage["/found/Small.java"] = FileLinesType(3); /* 3 lines */
  state.FilePath = "/found/Small.java";

  /* Now a <sourcefile> for a file that can't be found; FilePath is left
     pointing at Small.java. */
  state.StartElementSourcefile("Missing.java");

  /* A <line number="500" .../> for Missing.java is recorded against
     Small.java's 3-line vector at index 500. */
  state.LineEntry(500, 1);
  return 0;
}
