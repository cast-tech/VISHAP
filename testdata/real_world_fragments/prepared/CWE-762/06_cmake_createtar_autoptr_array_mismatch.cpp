/*
 * Repo: cmake
 * Commit: 43d07f6620df4ab98f1cff56c0c2cc5262df08e0
 * CVE: none
 * Original file: Source/cmSystemTools.cxx
 * Original function: cmSystemTools::CreateTar()
 *
 * Bug: `realName` is allocated with array-new[], but wrapped in
 * std::auto_ptr<char>, whose destructor always calls scalar `delete`
 * (never `delete[]`) on the pointer it owns. Freeing new[]-allocated
 * memory with plain `delete` is undefined behavior (a classic
 * allocation/deallocation-routine mismatch), reported by valgrind as
 * "Mismatched free() / delete / delete []".
 *
 * std::auto_ptr was removed from the C++ standard library; this fragment
 * reimplements just enough of its (always-scalar-delete) destructor
 * behavior to preserve the exact mismatch shown in the original commit.
 */
#include <cstring>

/* Minimal stand-in for std::auto_ptr<char>: single-ownership, always
   calls scalar `delete` in its destructor -- exactly like the real
   (now-removed) std::auto_ptr<T> did, regardless of how T[] was
   allocated. */
template <typename T>
class AutoPtrLike
{
public:
  explicit AutoPtrLike(T* p) : ptr_(p) {}
  ~AutoPtrLike() { delete ptr_; } /* always scalar delete, never delete[] */
  T* get() const { return ptr_; }

private:
  T* ptr_;
};

static bool tar_open_stub(char const* realName)
{
  return realName != nullptr; /* stands in for libtar's tar_open() */
}

static bool CreateTarOld(char const* outFileName)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  /* Ok, this libtar is not const safe. for now use auto_ptr hack */
  char* realName = new char[strlen(outFileName) + 1]; /* new[] allocation */
  AutoPtrLike<char> realNamePtr(realName); /* destructor: scalar `delete` */
  strcpy(realName, outFileName);

  bool ok = tar_open_stub(realName);
  /* realNamePtr's destructor runs here (or earlier, on any of several
     mid-function early returns in the real code), calling
     `delete realName` on memory that was allocated with `new[]`. */
  return ok;
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  CreateTarOld("/tmp/archive.tar"); /* mismatched new[] / delete on exit */
  return 0;
}
