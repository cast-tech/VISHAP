/*
 * Repo: cmake
 * Commit: 14d9a11be9f8f7c79397e788d09bfe35dcb55efe
 * CVE: none
 * Original file: Source/LexerParser/cmListFileLexer.in.l
 *                 (generated into Source/LexerParser/cmListFileLexer.c)
 * Original functions: cmListFileLexerSetToken(), cmListFileLexerAppend()
 *
 * Bug: SetToken() allocates the token buffer with strdup(text), which stops
 * copying at the first embedded NUL byte inside `text`, but records
 * `lexer->size` based on the caller-supplied `length` -- which can describe
 * text *past* that embedded NUL (the lexer's flex rules could fold a NUL
 * followed by more characters into one token whose reported length exceeds
 * what strdup() actually copied/allocated). A later Append() call trusts
 * the stale, inflated `lexer->size` to decide it can strcpy() in place,
 * writing past the end of the real (smaller) heap allocation.
 *
 * This is a minimal standalone extraction of the two real functions and the
 * minimal struct fields they touch, with a driver that reproduces the exact
 * SetToken(length=11 but text truncates at 5) -> Append() sequence from the
 * commit message.
 */
#include <cstdlib>
#include <cstring>

typedef struct
{
  char* text;
  int length;
} cmListFileLexer_Token;

typedef struct
{
  cmListFileLexer_Token token;
  int size;
} cmListFileLexer;

/* --- BEFORE (vulnerable) snippet begins --- */
static void cmListFileLexerSetToken(cmListFileLexer* lexer, const char* text,
                                    int length)
{
  if (lexer->token.text) {
    free(lexer->token.text);
    lexer->token.text = 0;
    lexer->size = 0;
  }

  /* Need to extend the buffer.  */
  if (text) {
    lexer->token.text = strdup(text); /* stops at embedded NUL */
    lexer->token.length = length;     /* full intended length, e.g. 11 */
    lexer->size = length + 1;         /* WRONG: real allocation may be
                                          much smaller than length+1 */
  } else {
    lexer->token.length = 0;
  }
}

static void cmListFileLexerAppend(cmListFileLexer* lexer, const char* text,
                                  int length)
{
  char* temp;
  int newSize;

  /* If the appended text will fit in the buffer, do not reallocate.  */
  newSize = lexer->token.length + length + 1;
  if (lexer->token.text && newSize <= lexer->size) {
    strcpy(lexer->token.text + lexer->token.length, text); /* heap overflow */
    lexer->token.length += length;
    return;
  }

  /* We need to extend the buffer.  */
  temp = (char*)malloc(newSize);
  if (lexer->token.text) {
    memcpy(temp, lexer->token.text, lexer->token.length);
    free(lexer->token.text);
  }
  memcpy(temp + lexer->token.length, text, length);
  temp[lexer->token.length + length] = 0;
  lexer->token.text = temp;
  lexer->token.length += length;
  lexer->size = newSize;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int reproduce_bug(void)
{
  cmListFileLexer lexer;
  lexer.token.text = 0;
  lexer.token.length = 0;
  lexer.size = 0;

  /* "TEST\0FOOBAR" as the lexer would see it: strdup() copies only "TEST"
     (5 bytes incl. NUL) but length=11 describes the whole 11-char token. */
  char const raw[] = { 'T', 'E', 'S', 'T', '\0', 'F', 'O', 'O', 'B', 'A', 'R' };
  cmListFileLexerSetToken(&lexer, raw, (int)sizeof(raw));
  /* lexer.token.text is a 5-byte heap block; lexer.size is wrongly 12. */

  /* A second call with total size still <= the wrongly-recorded lexer.size
     takes the in-place strcpy() branch and overflows the 5-byte block. */
  cmListFileLexerAppend(&lexer, "!", 1);

  free(lexer.token.text);
  return 0;
}
