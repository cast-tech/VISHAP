/*
 * Repo: postgres/postgres
 * Commit: 76ab76f875a85d51da91dca18d64a6b717533ad9
 *   ("Avoid passing unintended format codes to snprintf().")
 * CVE: CVE-2026-6474
 * Original file: src/backend/utils/adt/timestamp.c
 * Original function: timeofday()
 * Bug: timeofday() built a printf-style template with pg_strftime(),
 *   embedding the current time zone's name/abbreviation via the `%Z`
 *   strftime conversion, and then passed that template directly as the
 *   FORMAT STRING to snprintf() to substitute in the microseconds:
 *
 *       pg_strftime(templ, sizeof(templ),
 *                   "%a %b %d %H:%M:%S.%%06d %Y %Z", tm);
 *       snprintf(buf, sizeof(buf), templ, tp.tv_usec);
 *
 *   The code assumed pg_strftime()'s output could contain no stray '%'
 *   characters besides the intentional literal `%%06d`. That assumption
 *   does not hold for `%Z`: PostgreSQL lets a session set an arbitrary
 *   POSIX/IANA time zone, and some zone abbreviations/names can
 *   themselves contain '%' characters. A crafted time zone setting
 *   therefore lets an attacker smuggle extra printf conversion
 *   specifiers into `templ`, which snprintf() then interprets --
 *   letting `timeofday()` disclose portions of server memory (or
 *   crash) to an authenticated but otherwise-unprivileged session.
 *   Fixed by generating the date/time and zone-name portions as two
 *   separate pg_strftime() calls and concatenating them as literal
 *   STRING DATA (`"%s.%06d %s"`, never re-interpreting the zone name as
 *   a format string) rather than as one snprintf() format template.
 * Fragment note: `pg_strftime()` stubbed to a function that copies a
 *   caller-supplied (attacker-influenceable) zone-name string into the
 *   template, matching how a crafted zone abbreviation reaches `templ`
 *   in the real code.
 */
#include <stdio.h>
#include <string.h>

/* Stand-in for pg_strftime(): formats the fixed date/time portion and
   appends the (here: attacker-influenceable) time zone abbreviation
   for the %Z conversion, exactly as the real strftime-family call
   does for a session's configured time zone. */
static void pg_strftime_template(char *out, size_t outsz,
                                  const char *tz_abbrev)
{
    snprintf(out, outsz, "%%a %%b %%d %%H:%%M:%%S.%%%%06d %%Y %s", tz_abbrev);
}

/*
 * Models timeofday()'s template-then-snprintf construction.
 */
static void timeofday_format(char *buf, size_t bufsz, long usec,
                              const char *tz_abbrev)
{
    char templ[128];

    /* --- BEFORE (vulnerable) snippet begins --- */
    pg_strftime_template(templ, sizeof(templ), tz_abbrev);
    snprintf(buf, bufsz, templ, usec); /* templ embeds tz_abbrev
                                           verbatim: any '%' it
                                           contains is interpreted as a
                                           real conversion specifier
                                           here */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    char buf[256];

    /* A crafted/malicious time zone abbreviation containing extra
       format specifiers, smuggled into `templ` and then interpreted
       by snprintf() as real conversions -- reading unintended
       arguments off the stack. */
    const char *crafted_tz_abbrev = "%s%s%s%s%n";

    timeofday_format(buf, sizeof(buf), 123456, crafted_tz_abbrev);
    printf("timeofday: %s\n", buf);
    return 0;
}
