/*
 * Repo: cmake
 * Commit: 9d208c5b99301c4dd608e3969483bb6a1bb6aba5
 * CVE: none
 * Original file: Source/cmSystemTools.cxx
 * Original function: extract_tar()
 *
 * Bug: when archive_read_open_filename() fails (badly formatted/corrupt
 * input archive), the error path freed `ext` and closed `a`, but never
 * called archive_read_free(a) or archive_match_free(matching), leaking
 * both.
 */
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
static bool ArchiveError(char const*, archive*) { return false; }

static int cm_archive_read_open_filename(archive*, char const*, int)
{
  return 1; /* simulate: badly formatted input archive */
}

static bool extract_tar_old(char const* arFileName)
{
  struct archive* a = archive_read_new();
  struct archive* ext = archive_write_disk_new();
  struct archive* matching = archive_match_new();

  /* --- BEFORE (vulnerable) snippet begins --- */
  int r = cm_archive_read_open_filename(a, arFileName, 10240);
  if (r) {
    ArchiveError("Problem with archive_read_open_filename(): ", a);
    archive_write_free(ext);
    archive_read_close(a);
    return false; /* leaks `a` and `matching` */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  archive_match_free(matching);
  archive_write_free(ext);
  archive_read_close(a);
  archive_read_free(a);
  return true;
}

int reproduce_bug(void)
{
  extract_tar_old("corrupt.tar");
  return 0;
}
