/*
 * Repo: pothos/udisks
 * Commit: e369a9b4b08e9373c814c05328b366c938284eb5
 * CVE: CVE-2018-17336
 * NVD CWE: CWE-134
 * Original file: unknown
 * Original function: udisks_log
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): UDisks 2.8.0 has a format string vulnerability in udisks_log in udiskslogging.c, allowing attackers to obtain sensitive information (stack contents), cause a denial of service (memory corruption), or possibly have unspecified other impact via a malformed filesystem label, as demonstrated by %d or %n substrings.
 * Fix (changed lines, for reference):
 *   -                     "MESSAGE", message, "THREAD_ID", "%d", (gint) syscall (SYS_gettid),
 *   +                     "MESSAGE", "%s", message, "THREAD_ID", "%d", (gint) syscall (SYS_gettid),
 */
udisks_log (UDisksLogLevel     level,
            const gchar       *function,
            const gchar       *location,
            const gchar       *format,
            ...)
{
  va_list var_args;
  gchar *message;

  va_start (var_args, format);
  message = g_strdup_vprintf (format, var_args);
  va_end (var_args);

#if GLIB_CHECK_VERSION(2, 50, 0)
  g_log_structured ("udisks", (GLogLevelFlags) level,
                    "MESSAGE", message, "THREAD_ID", "%d", (gint) syscall (SYS_gettid),
                    "CODE_FUNC", function, "CODE_FILE", location);
#else
  g_log ("udisks", level, "[%d]: %s [%s, %s()]", (gint) syscall (SYS_gettid), message, location, function);
#endif

  g_free (message);
}
