/*
 * Repo: FFmpeg
 * Commit: 7bda4f9d1549816a9f01709affe723962899c2c7
 * CVE: none (fixes issue #23662)
 * Original file: fftools/opt_common.c (function print_program_info)
 *
 * BEFORE (vulnerable) snippet: build-time macros FFMPEG_VERSION /
 * FFMPEG_CONFIGURATION are concatenated directly into the av_log()
 * format-string literal via C string-literal concatenation. A stray '%' in
 * those build strings is interpreted as a conversion specifier.
 *
 * FFMPEG_VERSION / FFMPEG_CONFIGURATION are stubbed as string-literal
 * macros purely so the string-literal concatenation parses; in the real
 * build they come from configure-generated config.h.
 */

#define FFMPEG_VERSION "6.1"
#define FFMPEG_CONFIGURATION "--enable-gpl"
#define INDENT 1
#define SHOW_COPYRIGHT 2
#define CONFIG_THIS_YEAR 2026

extern const char *program_name;
extern int program_birth_year;
extern const char *CC_IDENT;

void av_log(void *ctx, int level, const char *fmt, ...);

static void print_program_info(int flags, int level)
{
    const char *indent = flags & INDENT? "  " : "";

    av_log(NULL, level, "%s version " FFMPEG_VERSION, program_name);
    if (flags & SHOW_COPYRIGHT)
        av_log(NULL, level, " Copyright (c) %d-%d the FFmpeg developers",
               program_birth_year, CONFIG_THIS_YEAR);
    av_log(NULL, level, "\n");
    av_log(NULL, level, "%sbuilt with %s\n", indent, CC_IDENT);

    av_log(NULL, level, "%sconfiguration: " FFMPEG_CONFIGURATION "\n", indent);
}
