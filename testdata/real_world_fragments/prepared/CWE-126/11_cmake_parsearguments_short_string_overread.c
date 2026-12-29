/*
 * Repo: cmake
 * Commit: 75e8af3354c42ce42abb4bece351fe1a8b99d96a
 * CVE: none
 * Original file: Source/cmSystemTools.cxx
 * Original function: cmSystemTools::ParseArguments()
 *
 * Bug: to detect a Windows-style leading path, the code reads command[0]
 * through command[3] unconditionally. For a short command string (NUL
 * terminated before index 3), the comparisons after the NUL byte read
 * past the end of the string's allocation.
 */
#include <cstring>

static bool HasWindowsLeadingPath(char const* command)
{
  bool win_path = false;

  /* --- BEFORE (vulnerable) snippet begins --- */
  if ((command[0] != '/' && command[1] == ':' && command[2] == '\\') ||
      (command[0] == '\"' && command[1] != '/' && command[2] == ':' &&
       command[3] == '\\') ||
      (command[0] == '\'' && command[1] != '/' && command[2] == ':' &&
       command[3] == '\\') ||
      (command[0] == '\\' && command[1] == '\\')) {
    win_path = true;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  return win_path;
}

int reproduce_bug(void)
{
  char short_command[] = "C"; /* 2 bytes total: 'C', '\0' */
  /* command[1] == '\0' (fine), but command[2] and beyond read past the
     2-byte allocation in the "\"..." and "'..." comparison arms once
     command[0] happens to equal '"' or '\'' in a longer-but-still-short
     input, e.g. "\"C" (3 bytes: '"','C','\0') reads command[3] out of
     bounds. */
  char quoted_short_command[] = "\"C";
  (void)HasWindowsLeadingPath(short_command);
  (void)HasWindowsLeadingPath(quoted_short_command);
  return 0;
}
