/*
 * Repo: cmake
 * Commit: 7899e5369126599aa05689b9ddfd233d2f317910
 * CVE: none
 * Original file: Source/CursesDialog/cmCursesMainForm.cxx
 * Original function: cmCursesMainForm::UpdateStatusBar()
 *
 * Bug: missing parentheses in the memset length expression. The intent is
 * `width - (curFieldLen + helpLen + 2)`, matching the guard just above it,
 * but the code computes `(width - curFieldLen) + helpLen + 2`, which is far
 * larger whenever helpLen is non-trivial and width is large (e.g. a wide
 * terminal). memset then writes past the end of the fixed-size stack
 * buffer `bar`.
 */
#include <cstring>

static const int MAX_WIDTH = 512;

static void UpdateStatusBar(char* bar, int width, int curFieldLen,
                            const char* help)
{
  int helpLen = static_cast<int>(strlen(help));

  /* --- BEFORE (vulnerable) snippet begins --- */
  strncpy(bar + curFieldLen + 2, help, width - curFieldLen - 2);
  if (curFieldLen + helpLen + 2 < width) {
    memset(bar + curFieldLen + helpLen + 2, ' ',
           width - curFieldLen + helpLen + 2);
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  char bar[MAX_WIDTH];
  /* A wide terminal (width > ~270) with a short current field and short
     help text makes `width - curFieldLen + helpLen + 2` far exceed the
     remaining space in `bar`. */
  UpdateStatusBar(bar, 300, 2, "ok");
  return 0;
}
