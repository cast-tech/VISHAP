/* Minimal stub for <inttypes.h> - NOT a real implementation.
 *
 * c2cpg's C/C++ frontend (Eclipse CDT) never resolves system headers (this
 * project deliberately doesn't enable --with-include-auto-discovery - see
 * engine/cpg_builder.py's own build_cpg docstring for the measured
 * regression that caused), so `#include <inttypes.h>` normally resolves to
 * nothing and PRId64/SCNd64/etc. are left as bare, unresolved macro tokens.
 * Confirmed by direct incident: `fscanf(stdin, "%" SCNd64, &data)` - an
 * adjacent-string-literal-plus-unresolved-macro shape - makes CDT's fuzzy
 * parser drop the ENTIRE fscanf call from the CPG (not just fail to expand
 * the macro), silently making that call invisible to every checker's taint
 * analysis. Measured: 176 CWE-191 files alone reference one of these macros.
 *
 * This stub exists purely to make each macro expand to SOME string literal
 * token, so the surrounding call parses successfully - the literal VALUE
 * doesn't matter for static analysis (nothing here is ever compiled/run),
 * only that it keeps the adjacent-string-literal syntax valid.
 */
#ifndef _VISHAP_STUB_INTTYPES_H
#define _VISHAP_STUB_INTTYPES_H

#define PRId8  "d"
#define PRIu8  "u"
#define PRIx8  "x"
#define PRId16 "d"
#define PRIu16 "u"
#define PRIx16 "x"
#define PRId32 "d"
#define PRIu32 "u"
#define PRIx32 "x"
#define PRId64 "ld"
#define PRIu64 "lu"
#define PRIx64 "lx"
#define PRIo64 "lo"

#define SCNd8  "hhd"
#define SCNu8  "hhu"
#define SCNx8  "hhx"
#define SCNd16 "hd"
#define SCNu16 "hu"
#define SCNx16 "hx"
#define SCNd32 "d"
#define SCNu32 "u"
#define SCNx32 "x"
#define SCNd64 "ld"
#define SCNu64 "lu"
#define SCNx64 "lx"
#define SCNo64 "lo"

#endif
