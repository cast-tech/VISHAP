/*
 * Repo: cmake
 * Commit: ccd46122962929c9a2a9f8cb50f4a8ef6e654660
 * CVE: none
 * Original file: Source/cmJSONState.h
 *
 * Bug: `allowComments` was added with no in-class initializer and no
 * constructor sets it either, so a default-constructed cmJSONState leaves
 * it holding indeterminate memory, later read as a real condition.
 */
#include <string>
#include <vector>

struct JsonPair
{
  int dummy;
};
struct JsonError
{
  int dummy;
};

class cmJSONState
{
public:
  std::vector<JsonPair> parseStack;
  std::vector<JsonError> errors;
  std::string doc;

  /* --- BEFORE (vulnerable) snippet begins --- */
  bool allowComments; /* no initializer; no constructor sets it */
  /* --- BEFORE (vulnerable) snippet ends --- */
};

int reproduce_bug(void)
{
  cmJSONState state; /* state.allowComments holds indeterminate memory */
  if (state.allowComments) { /* reads an uninitialized bool */
    return 1;
  }
  return 0;
}
