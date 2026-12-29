/*
 * Repo: cmake
 * Commit: f5837f0ac9527042c008884ac16eafec8a6a56c2
 * CVE: none
 * Original file: Source/cmFindBase.cxx
 * Original function: entry_to_remove::operator()
 *
 * Bug: index_to_remove is counted up while scanning for the count-th
 * occurrence of `value`. If the match is never found, the loop runs to
 * completion without break, leaving index_to_remove == entries.size(), and
 * entries.erase(entries.begin() + index_to_remove) is called with an
 * out-of-bounds iterator (one past end()).
 */
#include <string>
#include <vector>

struct entry_to_remove
{
  long count;
  std::string value;

  bool valid() const { return this->count > 0; }

  void operator()(std::vector<std::string>& entries)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (this->valid()) {
      long to_skip = this->count;
      long index_to_remove = 0;
      for (auto const& path : entries) {
        if (path == this->value && --to_skip == 0) {
          break;
        }
        ++index_to_remove;
      }
      entries.erase(entries.begin() + index_to_remove); /* can be end() */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  std::vector<std::string> entries = { "/usr/lib", "/usr/local/lib" };
  /* Ask to skip the 5th occurrence of a value that appears 0 times: the
     scan never breaks, so index_to_remove ends up == entries.size(). */
  entry_to_remove remover{ 5, "/does/not/exist" };
  remover(entries);
  return 0;
}
