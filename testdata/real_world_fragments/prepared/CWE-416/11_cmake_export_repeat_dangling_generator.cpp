/*
 * Repo: cmake
 * Commit: 8affe9aa336b873e9c8e40ec5911ffe23c2ef03a
 * CVE: none
 * Original file: Source/cmExportCommand.cxx, Source/cmGlobalGenerator.cxx,
 *                 Source/cmMakefile.cxx
 * Original functions: cmExportCommand(), cmGlobalGenerator::AddBuildExportSet(),
 *                      cmMakefile::GetExportBuildFileGenerators()
 *
 * Bug: cmGlobalGenerator::BuildExportSets owns cmExportBuildFileGenerator
 * instances (keyed by output file name) via unique_ptr, while
 * cmMakefile::ExportBuildFileGenerators separately holds non-owning raw
 * pointers to the SAME objects. A second export() call to the same output
 * FILE overwrites the map entry for that key, destroying the FIRST call's
 * generator (because the map owns it via unique_ptr), leaving the
 * cmMakefile's raw pointer dangling.
 */
#include <map>
#include <memory>
#include <string>
#include <vector>

struct ExportBuildFileGenerator
{
  std::string FileName;
  explicit ExportBuildFileGenerator(std::string f) : FileName(std::move(f)) {}
  std::string const& GetMainExportFileName() const { return FileName; }
};

struct GlobalGeneratorLike
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::map<std::string, std::unique_ptr<ExportBuildFileGenerator>>
    BuildExportSets;

  void AddBuildExportSet(std::unique_ptr<ExportBuildFileGenerator> gen)
  {
    /* overwriting an existing map entry for the same file name destroys
       the previous unique_ptr's pointee right here */
    this->BuildExportSets[gen->GetMainExportFileName()] = std::move(gen);
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
};

struct MakefileLike
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::vector<ExportBuildFileGenerator*> ExportBuildFileGenerators;

  void AddExportBuildFileGenerator(ExportBuildFileGenerator* gen)
  {
    this->ExportBuildFileGenerators.push_back(gen); /* non-owning */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
};

static void ExportCommandOld(MakefileLike& mf, GlobalGeneratorLike& gg,
                             std::string const& fileName)
{
  auto ebfg = std::make_unique<ExportBuildFileGenerator>(fileName);
  mf.AddExportBuildFileGenerator(ebfg.get()); /* raw pointer #1 into ebfg */
  gg.AddBuildExportSet(std::move(ebfg));      /* ownership transferred; a
                                                  repeat call with the same
                                                  fileName destroys THIS
                                                  object via the map
                                                  overwrite below */
}

int reproduce_bug(void)
{
  MakefileLike mf;
  GlobalGeneratorLike gg;

  ExportCommandOld(mf, gg, "foo.cmake"); /* first export(): mf holds ptr #1 */
  ExportCommandOld(mf, gg, "foo.cmake"); /* second export(): overwrites the
                                            map entry, freeing the FIRST
                                            generator that ptr #1 points to */

  /* Real code later does, e.g., RemoveExportBuildFileGeneratorCMP0024() or
     ComputeBuildFileGenerators(), iterating mf.ExportBuildFileGenerators
     and dereferencing each pointer -- ptr #1 is now dangling. */
  for (auto* gen : mf.ExportBuildFileGenerators) {
    std::string name = gen->GetMainExportFileName(); /* UAF for ptr #1 */
    (void)name;
  }
  return 0;
}
