/*
 * Repo: cmake
 * Commit: 3ce26c57ba06b5a02e153b8bb16eb8c60938e4ce
 * CVE: none
 * Original file: Source/cmMakefileTargetGenerator.cxx
 * Original function: cmMakefileTargetGenerator::CreateLinkLibs()
 *
 * Bug: GetLinkInformation() can return nullptr when link information
 * can't be computed for the target's configuration. The result was passed
 * straight into OutputLinkLibraries() with no NULL check.
 */
#include <string>

struct ComputeLinkInformation
{
  std::string LinkFlags;
};

struct GeneratorTargetLike
{
  bool LinkInfoAvailable;

  ComputeLinkInformation* GetLinkInformation(std::string const& /*config*/) const
  {
    if (!this->LinkInfoAvailable) {
      return nullptr; /* legitimate failure case */
    }
    static ComputeLinkInformation info{ "-lfoo" };
    return &info;
  }
};

static void OutputLinkLibraries(ComputeLinkInformation* pcli,
                                std::string& linkLibs,
                                std::string& frameworkPath,
                                std::string& linkPath)
{
  /* Real code reads pcli->... extensively here. */
  linkLibs += pcli->LinkFlags; /* NULL deref when pcli is nullptr */
  (void)frameworkPath;
  (void)linkPath;
}

static void CreateLinkLibsOld(GeneratorTargetLike const& target,
                              std::string& linkLibs)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  std::string frameworkPath;
  std::string linkPath;
  ComputeLinkInformation* pcli = target.GetLinkInformation("Debug");
  OutputLinkLibraries(pcli, linkLibs, frameworkPath, linkPath);
  linkLibs = frameworkPath + linkPath + linkLibs;
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  GeneratorTargetLike target{ /*LinkInfoAvailable=*/false };
  std::string linkLibs;
  CreateLinkLibsOld(target, linkLibs);
  return 0;
}
