/*
 * Repo: cmake
 * Commit: 8661e7052c4f711f13e7168231276e23c4c0defd
 * CVE: none
 * Original file: Source/LexerParser/cmExprParser.y
 *                 (generated into Source/LexerParser/cmExprParser.cxx)
 * Original construct: the `term: term exp_DIVIDE unary` grammar action in
 *                      math(EXPR) expression evaluation
 *
 * Bug: math(EXPR result "<a> / <b>") evaluates the division with the raw
 * C `/` operator and no check that `<b>` (fully user-controlled CMake
 * language text) is non-zero, causing an integer divide-by-zero / SIGFPE.
 */

/* --- BEFORE (vulnerable) snippet begins --- */
static long EvalDivide(long numerator, long denominator)
{
  return numerator / denominator; /* no zero-check on denominator */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int reproduce_bug(void)
{
  /* Corresponds to: math(EXPR result "1 / 0") */
  long result = EvalDivide(1, 0);
  return (int)result;
}
