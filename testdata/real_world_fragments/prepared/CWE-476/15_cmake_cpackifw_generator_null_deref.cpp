/*
 * Repo: cmake
 * Commit: 90c2f138ee27ad7b36c058e9e791b6359793f58b
 * CVE: none
 * Original file: Source/CPack/IFW/cmCPackIFWInstaller.cxx
 * Original function: cmCPackIFWInstaller::ConfigureFromOptions()
 *
 * Bug: a warning message reporting the current QtIFW version read
 * this->Generator->FrameworkVersion.data() directly. Generator can be
 * nullptr when no QtIFW generator instance is associated yet.
 */
#include <sstream>
#include <string>

struct IFWGenerator
{
  std::string FrameworkVersion;
};

struct CPackIFWInstallerLike
{
  IFWGenerator* Generator = nullptr; /* can legitimately be null */

  std::string WarnUnsupportedPageListOptionOld(std::string const& option)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    std::ostringstream msg;
    msg << "Option CPACK_IFW_PACKAGE_WIZARD_SHOW_PAGE_LIST is set to \""
        << option
        << "\", but it is only supported with QtIFW version 4.0 or later. "
           "It is being ignored because you are using QtIFW version "
        << this->Generator->FrameworkVersion.data(); /* NULL deref */
    return msg.str();
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  CPackIFWInstallerLike installer; /* installer.Generator is nullptr */
  std::string warning =
    installer.WarnUnsupportedPageListOptionOld("controlScript");
  (void)warning;
  return 0;
}
