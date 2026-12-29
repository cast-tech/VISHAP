/*
 * Repo: sumatrapdfreader/sumatrapdf
 * Commit: 291aa80592371d5f6c52eec2d7179b718fd73c8b ("Fix ASan bad-free
 * in ExifParser dump line cleanup")
 * CVE: none (found via ASan while stress-testing images with EXIF data)
 * Original file: src/base/Exif.cpp
 * Original functions: AppendLine(), ExifParser::Reset()
 *
 * Bug: while parsing EXIF metadata, AppendLine() records one
 * human-readable debug line per tag into `parser.dumpLines`, a
 * `StrVec` (string vector). `StrVec::Append()` does NOT take
 * ownership of the pointer it's given -- it COPIES the string's bytes
 * into its own internal arena (a shared, page-based bump allocator)
 * and stores a pointer into THAT arena. The vulnerable code first made
 * an extra heap copy before appending:
 *
 *     TempStr line = fmt(...);
 *     parser.dumpLines.Append(str::Dup(line));   -- str::Dup() mallocs
 *                                                    a fresh copy...
 *                                                    ...which Append()
 *                                                    then copies AGAIN
 *                                                    into its arena.
 *
 * ExifParser::Reset() then iterated `dumpLines` and called
 * `str::Free()` (a malloc-family free) on every entry:
 *
 *     for (Str line : dumpLines) {
 *         str::Free(line);
 *     }
 *
 * But the pointers actually stored in `dumpLines` are NOT the
 * `str::Dup()`-returned pointers -- they are addresses inside
 * `StrVec`'s shared arena allocation, which was obtained as ONE big
 * block and is owned/released by the arena itself, not per-entry.
 * Calling `free()` on an address that is merely an offset into a
 * larger allocation (rather than a pointer malloc() itself returned)
 * is a CWE-590 violation: AddressSanitizer reports it identically to
 * freeing non-heap memory -- "attempting free on address which was
 * not malloc()-ed". The fix removes the manual free loop entirely
 * (the arena owns and releases that memory as a whole) and stops
 * making the now-pointless intermediate `str::Dup()` copy, appending
 * the formatted line directly since `Append()` already copies it.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "attempting free on address which was not malloc()-ed",
 * pointing into the middle of the arena's single backing allocation,
 * at the `free(dumpLines->lines[i]);` call below for the second and
 * third recorded lines (the first happens to sit at the arena's exact
 * base address, so only later entries are guaranteed to be caught --
 * exactly as many real EXIF images with several tags would trigger).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARENA_CAP  4096
#define MAX_LINES  16

/* Minimal stand-in for StrVec's internal arena-page allocator: one
 * single backing allocation that many strings are bump-copied into. */
typedef struct {
    char *base;
    size_t used;
} StrArena;

typedef struct {
    char *lines[MAX_LINES];
    int count;
} StrVec; /* stand-in for `dumpLines` */

static void arena_init(StrArena *a)
{
    a->base = malloc(ARENA_CAP);
    a->used = 0;
}

/* Mirrors StrVec::Append(): copies the given string's bytes into the
 * vector's own arena and stores/returns a pointer INTO that arena --
 * never the caller's original pointer. */
static char *strvec_append(StrVec *v, StrArena *a, const char *s)
{
    size_t len = strlen(s) + 1;
    char *dst = a->base + a->used;

    memcpy(dst, s, len);
    a->used += len;
    v->lines[v->count++] = dst;
    return dst;
}

/* --- BEFORE (vulnerable) snippet begins: src/base/Exif.cpp --- */
static void
append_line(StrVec *dumpLines, StrArena *arena, const char *fmt_line)
{
    /* real code: parser.dumpLines.Append(str::Dup(line));
     * str::Dup() allocates a fresh heap copy purely to have a
     * persistent pointer to pass into Append() -- but Append() copies
     * the bytes AGAIN into its own arena, so what ends up stored in
     * dumpLines is an arena pointer, not this one. */
    char *duped = strdup(fmt_line); /* str::Dup(line) */
    strvec_append(dumpLines, arena, duped);
    free(duped); /* the transient dup itself is fine to release here;
                     dumpLines never held a reference to it */
}

static void
exif_parser_reset(StrVec *dumpLines)
{
    /* CWE-590: every entry here is a pointer into the shared arena's
     * ONE backing allocation, not an individually malloc()-obtained
     * block -- freeing them is a free() of memory not returned by
     * malloc(). */
    for (int i = 0; i < dumpLines->count; i++) {
        free(dumpLines->lines[i]);
    }
    dumpLines->count = 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    StrArena arena;
    StrVec dumpLines;

    arena_init(&arena);
    dumpLines.count = 0;

    /* Several EXIF tags being dumped, exactly as AppendLine() is
     * called once per tag while parsing a real image's metadata. */
    append_line(&dumpLines, &arena, "Make (ASCII): Canon");
    append_line(&dumpLines, &arena, "Model (ASCII): Canon EOS 5D");
    append_line(&dumpLines, &arena, "DateTime (ASCII): 2020:01:01 12:00:00");

    exif_parser_reset(&dumpLines);

    free(arena.base);
    printf("done\n");
    return 0;
}
