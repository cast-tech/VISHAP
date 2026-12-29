/*
 * Repo: neomutt/neomutt
 * Commit: 65d64a5b60a4a3883f2cd799d92c6091d8854f23
 * CVE: CVE-2018-14353
 * NVD CWE: CWE-191
 * Original file: imap/util.c
 * Original function: imap_quote_string
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): An issue was discovered in Mutt before 1.10.1 and NeoMutt before 2018-07-16. imap_quote_string in imap/util.c has an integer underflow.
 * Fix (changed lines, for reference):
 *   -       dlen -= 2;
 *   -       if (dlen == 0)
 *   +       if (dlen < 2)
 *   +       dlen -= 2;
 */
void imap_quote_string(char *dest, size_t dlen, const char *src, bool quote_backtick)
{
  const char *quote = "`\"\\";
  if (!quote_backtick)
    quote++;

  char *pt = dest;
  const char *s = src;

  *pt++ = '"';
  /* save room for trailing quote-char */
  dlen -= 2;

  for (; *s && dlen; s++)
  {
    if (strchr(quote, *s))
    {
      dlen -= 2;
      if (dlen == 0)
        break;
      *pt++ = '\\';
      *pt++ = *s;
    }
    else
    {
      *pt++ = *s;
      dlen--;
    }
  }
  *pt++ = '"';
  *pt = '\0';
}
