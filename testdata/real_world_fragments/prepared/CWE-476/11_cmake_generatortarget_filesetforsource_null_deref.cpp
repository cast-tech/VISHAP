/*
 * Repo: cmake
 * Commit: d9b9b4cd276a8fdd74784df4a2e5523276ccb2b2
 * CVE: none (CMake issue #27924)
 * Original file: Source/cmGeneratorTarget_Sources.cxx
 * Original function: cmGeneratorTarget::GetSourceFilePaths() (processFileSetEntry lambda)
 *
 * Bug: file names containing semicolons can be mangled inconsistently
 * between recording and lookup, so GetFileSetForSource() can legitimately
 * return nullptr. The lambda dereferenced the result unconditionally.
 */
#include <map>
#include <string>

enum class FileSetType
{
  HEADERS,
  SOURCES
};

struct GeneratorFileSet
{
  FileSetType Type;
  FileSetType GetType() const { return Type; }
};

struct SourceFile
{
  std::string Path;
  void SetProperty(std::string const&, std::string const&) {}
};

struct GeneratorTargetLike
{
  std::map<std::string, GeneratorFileSet> FileSetsByPath;

  GeneratorFileSet const* GetFileSetForSource(SourceFile const* sf) const
  {
    auto it = this->FileSetsByPath.find(sf->Path);
    if (it == this->FileSetsByPath.end()) {
      return nullptr; /* legitimately possible for a mangled semicolon path */
    }
    return &it->second;
  }

  void ProcessFileSetEntryOld(SourceFile* sf)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    auto const* fileSet = this->GetFileSetForSource(sf);
    if (fileSet->GetType() == FileSetType::HEADERS) { /* NULL deref */
      sf->SetProperty("HEADER_FILE_ONLY", "TRUE");
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  GeneratorTargetLike target;
  SourceFile sf{ "h\\;1.h" }; /* semicolon-containing path never registered
                                 under this exact mangled form */
  target.ProcessFileSetEntryOld(&sf);
  return 0;
}
