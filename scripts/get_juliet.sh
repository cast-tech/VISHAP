#!/usr/bin/env bash
# Downloads NIST Juliet Test Suite for C/C++ v1.3 (public domain, ~150 MB) and
# extracts the CWE directories VISHAP's Juliet benchmark uses into testdata/juliet/.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
URL="https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
DIRS="CWE121_Stack_Based_Buffer_Overflow CWE122_Heap_Based_Buffer_Overflow CWE124_Buffer_Underwrite
CWE126_Buffer_Overread CWE127_Buffer_Underread
CWE134_Uncontrolled_Format_String CWE191_Integer_Underflow CWE369_Divide_by_Zero
CWE401_Memory_Leak CWE415_Double_Free CWE416_Use_After_Free CWE457_Use_of_Uninitialized_Variable
CWE476_NULL_Pointer_Dereference CWE590_Free_Memory_Not_on_Heap CWE762_Mismatched_Memory_Management_Routines
CWE78_OS_Command_Injection"
dest=testdata/juliet
# Juliet 1.3 C/C++ includes CWE-129 cases inside other suites only.
if [[ ! -d "$dest/CWE129_Improper_Validation_of_Array_Index" ]]; then
    echo "Note: NIST Juliet 1.3 C/C++ has no standalone CWE-129 directory." >&2
fi

complete=true
for d in $DIRS; do
    [[ -d "$dest/$d" ]] || complete=false
done
if [[ "$complete" == true ]] && [[ -f "$dest/.installed-v1.3" && -s "$dest/testcasesupport/std_testcase.h" ]]; then
    echo "Juliet v1.3 already installed."
    exit 0
fi

mkdir -p .cache "$dest"
archive=.cache/juliet-v13.zip
if [[ ! -s "$archive" ]]; then
    tmp=$(mktemp .cache/juliet-XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    echo "Downloading Juliet v1.3 ..."
    curl -fsSL --retry 3 -o "$tmp" "$URL"
    unzip -tq "$tmp" >/dev/null
    mv "$tmp" "$archive"
fi
# Restore missing files without overwriting local edits or nesting directories.
stage=$(mktemp -d "$dest/.stage-XXXXXX")
trap 'rm -rf "$stage"' EXIT
patterns=('C/testcasesupport/*')
for d in $DIRS; do patterns+=("C/testcases/$d/*"); done
unzip -q "$archive" "${patterns[@]}" -d "$stage"
for src in "$stage/C/testcasesupport" "$stage/C/testcases/"*; do
    target="$dest/${src##*/}"
    if [[ -d "$target" ]]; then
        # Copy only absent files on a partial installation.
        python3 - "$src" "$target" <<'PYTHON'
from pathlib import Path
import shutil, sys
source, target = map(Path, sys.argv[1:])
for path in source.rglob('*'):
    dest = target / path.relative_to(source)
    if path.is_file() and not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
PYTHON
    else
        mv "$src" "$target"
    fi
done
test -s "$dest/testcasesupport/std_testcase.h"
touch "$dest/.installed-v1.3"
echo "Juliet v1.3 installed in $dest."
