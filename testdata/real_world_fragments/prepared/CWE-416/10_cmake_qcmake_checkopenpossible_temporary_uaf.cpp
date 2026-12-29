/*
 * Repo: cmake
 * Commit: ecc0086bfc754f5adc4e496ae025da4bb1796490
 * CVE: none
 * Original file: Source/QtDialog/QCMake.cxx
 * Original function: QCMake::checkOpenPossible()
 *
 * Bug: toLocal8Bit() returns a temporary byte-array. Taking .data() off of
 * it and storing the raw pointer in `auto data` keeps only a pointer into
 * the temporary's buffer; the temporary is destroyed at the end of the
 * full expression, so `data` is immediately dangling when it is used on
 * the next line.
 *
 * Minimal standalone extraction using a Qt-free "ByteArray"-like stand-in
 * that reproduces the same temporary-lifetime shape as QByteArray.
 */
#include <cstdlib>
#include <cstring>

struct ByteArray
{
  char* buf;
  explicit ByteArray(char const* s) { buf = strdup(s); }
  ~ByteArray() { free(buf); }
  char* data() const { return buf; }
};

struct QStringLike
{
  char const* text;
  ByteArray toLocal8Bit() const { return ByteArray(text); }
};

static bool CMakeInstanceOpen(char const* dir, bool /*touch*/)
{
  /* Real code reads/uses `dir` here; by the time this is called in the
     vulnerable version, `dir` already points at freed memory. */
  return dir != nullptr && dir[0] != '\0';
}

struct QCMakeLike
{
  QStringLike BinaryDirectory;

  bool checkOpenPossibleOld()
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    auto data = this->BinaryDirectory.toLocal8Bit().data(); /* dangling: the
                                                                temporary
                                                                ByteArray is
                                                                destroyed at
                                                                the end of
                                                                this full
                                                                expression */
    auto possible = CMakeInstanceOpen(data, true);
    return possible;
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  QCMakeLike qcmake{ QStringLike{ "/home/user/build" } };
  bool possible = qcmake.checkOpenPossibleOld(); /* reads freed memory */
  return possible ? 0 : 1;
}
