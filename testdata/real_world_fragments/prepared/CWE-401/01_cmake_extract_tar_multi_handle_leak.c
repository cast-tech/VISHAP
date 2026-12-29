/*
 * Repo: cmake
 * Commit: c31361d08949964cc908ec45c28e39b0350b6517
 * CVE: none
 * Original file: Source/cmSystemTools.cxx
 * Original function: extract_tar()
 *
 * Bug: extract_tar() allocates three libarchive-style handles up front.
 * Several early-return error paths free none, or only some, of them. The
 * PATTERNS-matches-nothing path (modeled below as `pattern_matched`) leaks
 * all three handles on every call.
 *
 * Minimal standalone extraction with stub archive_* functions standing in
 * for libarchive; the leaking control flow is preserved.
 */
#include <cstdlib>

struct archive
{
  int dummy;
};

static archive* archive_read_new(void) { return new archive(); }
static archive* archive_write_disk_new(void) { return new archive(); }
static archive* archive_match_new(void) { return new archive(); }
static void archive_read_free(archive* a) { delete a; }
static void archive_write_free(archive* a) { delete a; }
static void archive_match_free(archive* a) { delete a; }
static void archive_read_close(archive*) {}
static int archive_write_disk_set_options(archive*, int) { return 0; /* OK */ }

static bool ArchiveError(char const*, archive*) { return false; }

static bool extract_tar_old(bool extract, int flags, bool pattern_matched)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  struct archive* a = archive_read_new();
  struct archive* ext = archive_write_disk_new();
  if (extract) {
    if (archive_write_disk_set_options(ext, flags) != 0) {
      ArchiveError("Problem with archive_write_disk_set_options(): ", ext);
      archive_write_free(ext);
      archive_read_free(a);
      return false;
    }
  }

  struct archive* matching = archive_match_new();
  if (!matching) {
    return false; /* leaks `a` and `ext` */
  }

  /* Simulates: a PATTERNS entry matched nothing in the archive. */
  if (!pattern_matched) {
    /* real code: cmSystemTools::Error("tar: <pattern>: Not found in archive");
       return false; -- leaks all of `a`, `ext`, and `matching` */
    return false;
  }

  archive_match_free(matching);
  archive_write_free(ext);
  archive_read_close(a);
  archive_read_free(a);
  return true;
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  extract_tar_old(/*extract=*/true, /*flags=*/0, /*pattern_matched=*/false);
  return 0;
}
