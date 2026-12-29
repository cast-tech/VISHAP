"""Exact-location scoring: a marker comment selects the enclosing function's lines."""
from scripts.run_real_fragments_benchmark import extract_known_bug_lines

SRC = """#include <string.h>
static void helper(void) { }

void vulnerable(char *dst, const char *src)
{
    /* BUG: no length check */
    strcpy(dst, src);
}

int main(void) { char b[4]; vulnerable(b, "xxxxxxxx"); return 0; }
"""

def test_inline_marker_widens_to_enclosing_function():
    method, lines = extract_known_bug_lines(SRC)
    assert method != "none"
    assert 7 in lines
    assert 2 not in lines
    assert 10 not in lines
