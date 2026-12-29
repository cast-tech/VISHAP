/*
 * Repo: cmake
 * Commit: d1751fbf17d2c0e945f696b920fe0cf2a8ad14b2
 * CVE: none (found by cppcheck)
 * Original file: Source/CursesDialog/cmCursesLongMessageForm.cxx
 * Original function: cmCursesLongMessageForm::UpdateStatusBar()
 *
 * Bug: `bar` is declared with valid indices 0..MAX_WIDTH-1. When the
 * terminal width `x` is >= MAX_WIDTH, `width` is set to MAX_WIDTH exactly,
 * and `bar[width] = '\0';` then writes one byte past the end of the array.
 */

static const int MAX_WIDTH = 256;

static void UpdateStatusBar(int x)
{
  char bar[MAX_WIDTH];

  /* --- BEFORE (vulnerable) snippet begins --- */
  int width;
  if (x < MAX_WIDTH) {
    width = x;
  } else {
    width = MAX_WIDTH;
  }

  bar[width] = '\0';
  /* --- BEFORE (vulnerable) snippet ends --- */
  (void)bar;
}

int reproduce_bug(void)
{
  UpdateStatusBar(MAX_WIDTH); /* terminal exactly MAX_WIDTH columns wide */
  return 0;
}
