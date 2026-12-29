/*
 * Repo: cmake
 * Commit: 37966491675020cadcd0c94f2ce4e55627e39d65
 * CVE: none
 * Original file: Source/cmJSONState.cxx
 * Original function: cmJSONState::GetErrorMessage()
 *
 * Bug: GetErrorMessage() unconditionally calls message.pop_back() to trim
 * a trailing separator it always appends inside the loop over `errors`.
 * If called when `errors` is empty, `message` stays empty and
 * pop_back() on an empty std::string is undefined behavior -- it reads
 * (and "erases") a character before the start of the (empty) internal
 * buffer.
 */
#include <string>
#include <vector>

struct JsonError
{
  int jsonLocation;
};

struct cmJSONState
{
  std::vector<JsonError> errors;
  std::string doc;

  std::string GetJsonContext(int loc) { return "context"; }

  std::string GetErrorMessage(bool showContext)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    std::string message;
    for (auto const& error : this->errors) {
      message += this->doc.substr(0, error.jsonLocation);
      message += '\n';
      if (showContext) {
        message += this->GetJsonContext(error.jsonLocation);
        message += '\n';
      }
    }
    message.pop_back(); /* UB: reads/erases before the start when empty */
    return message;
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  cmJSONState state; /* state.errors is empty */
  std::string msg = state.GetErrorMessage(false);
  (void)msg;
  return 0;
}
