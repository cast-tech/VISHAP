/*
 * Repo: cmake (vendored copy: Source/kwsys)
 * Commit: f3035ff78d77b09eccd9e1f3881663e50ea204e4
 * CVE: none
 * Original file: Source/kwsys/SystemTools.cxx
 * Original function: SystemTools::GetParentDirectory()
 *
 * Bug: for the input "/", res.size() == 1 so cc = res.size()-1 == 0; since
 * res[0] == '/', the code does cc--, underflowing the unsigned size_type
 * cc from 0 to SIZE_MAX. The following loop then evaluates res[cc] with
 * cc == SIZE_MAX -- a wild out-of-bounds read.
 */
#include <string>

static void ConvertToUnixSlashes(std::string& /*path*/) { /* no-op here */ }

static std::string GetParentDirectory(char const* fileOrDir)
{
  if (!fileOrDir || !*fileOrDir) {
    return "";
  }
  std::string res = fileOrDir;
  ConvertToUnixSlashes(res);

  /* --- BEFORE (vulnerable) snippet begins --- */
  std::string::size_type cc = res.size() - 1;
  if (res[cc] == '/') {
    cc--; /* cc==0 here for input "/": underflows to SIZE_MAX */
  }
  for (; cc > 0; cc--) {
    if (res[cc] == '/') { /* res[SIZE_MAX]: wild out-of-bounds read */
      break;
    }
  }
  return res.substr(0, cc);
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  std::string parent = GetParentDirectory("/");
  (void)parent;
  return 0;
}
