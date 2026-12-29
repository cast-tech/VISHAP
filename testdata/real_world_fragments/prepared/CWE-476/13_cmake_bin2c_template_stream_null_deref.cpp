/*
 * Repo: cmake
 * Commit: 3a45596703c1b39d7abf4ab9ead78ea76a19c45b
 * CVE: none
 * Original file: Source/cmcmd.cxx
 * Original function: cmcmd::ExecuteCMakeCommand() (bin2c subcommand)
 *
 * Bug: Bin2CTemplateFile::TemplateStream defaults to nullptr and is only
 * assigned when --template-file is also given. --template-array-placeholder
 * / --template-length-placeholder can be supplied WITHOUT --template-file,
 * in which case later code still dereferences the null TemplateStream.
 */
#include <istream>
#include <optional>
#include <string>

struct Bin2CTemplateFile
{
  std::string ArrayPlaceholder = "array";
  std::string LengthPlaceholder = "length";
  std::istream* TemplateStream = nullptr; /* stays null without --template-file */
};

static void ProcessTemplate(Bin2CTemplateFile& templateFile)
{
  /* Real code reads from *templateFile.TemplateStream here to substitute
     placeholders into the generated C source. */
  char buf[64];
  templateFile.TemplateStream->read(buf, sizeof(buf)); /* NULL deref */
}

static void Bin2COld(std::optional<std::string> templateFilename,
                     std::optional<std::string> arrayPlaceholder)
{
  Bin2CTemplateFile templateFile;

  /* --- BEFORE (vulnerable) snippet begins --- */
  if (arrayPlaceholder) {
    templateFile.ArrayPlaceholder = *arrayPlaceholder;
    /* NOTE: real code only allocates/assigns TemplateStream inside the
       `if (templateFilename)` branch below -- this earlier assignment of
       ArrayPlaceholder has no matching check that templateFilename is
       also set. */
  }

  if (templateFilename) {
    /* would open the file and set templateFile.TemplateStream = &stream */
  }

  /* If arrayPlaceholder was given without templateFilename,
     templateFile.TemplateStream is still nullptr here. */
  ProcessTemplate(templateFile);
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  /* Corresponds to: cmake -E bin2c --template-array-placeholder arr */
  Bin2COld(/*templateFilename=*/std::nullopt, /*arrayPlaceholder=*/"arr");
  return 0;
}
