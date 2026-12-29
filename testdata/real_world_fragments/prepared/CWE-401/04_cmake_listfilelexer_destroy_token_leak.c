/*
 * Repo: cmake
 * Commit: ad3d5c59b3c57112e3b96812ee8a66b08dcd864e
 * CVE: none
 * Original file: Source/cmListFileLexer.in.l / Source/cmListFileLexer.c
 * Original function: cmListFileLexerDestroy()
 *
 * Bug: the current token's heap-allocated text buffer is normally freed
 * when replaced by a new token, or on clean EOF. If the lexer is destroyed
 * after a parse error but before EOF cleanup runs, cmListFileLexerDestroy()
 * tore down the scanner without ever freeing the still-held token buffer.
 */
#include <cstdlib>
#include <cstring>

typedef struct
{
  char* text;
} cmListFileLexer_Token;

typedef struct
{
  cmListFileLexer_Token token;
  int file; /* non-zero => "open file" for this minimal repro */
} cmListFileLexer;

static void cmListFileLexerSetToken(cmListFileLexer* lexer, char const* text,
                                    int length)
{
  if (lexer->token.text) {
    free(lexer->token.text);
    lexer->token.text = 0;
  }
  if (text) {
    lexer->token.text = strdup(text);
  }
  (void)length;
}

static void cmListFileLexerScannerDestroy(cmListFileLexer* /*lexer*/) {}

static void cmListFileLexerDestroyOld(cmListFileLexer* lexer)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  if (lexer->file) {
    cmListFileLexerScannerDestroy(lexer);
    lexer->file = 0;
  }
  /* lexer->token.text (if any) is never freed here */
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
  cmListFileLexer lexer;
  lexer.file = 1;
  lexer.token.text = 0;

  cmListFileLexerSetToken(&lexer, "unterminated_string_before_error", 33);

  /* Simulates: a parse error destroys the lexer before EOF is reached. */
  cmListFileLexerDestroyOld(&lexer); /* leaks lexer.token.text */
  return 0;
}
