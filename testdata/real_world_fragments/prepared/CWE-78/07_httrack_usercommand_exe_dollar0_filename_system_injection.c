/*
 * Repo: xroche/httrack
 * Commit: c47fc15c9c28c7cdf882dfe33c6d50fa54995f41 ("The name of a
 * saved page is pasted into the shell command -V runs (#1710)")
 * CVE: none (reported upstream by @sparktron in issue #1693; fixed as
 * a hardening commit, no CVE assigned)
 * Original file: src/htscore.c
 * Original function: usercommand_exe()
 *
 * Bug: HTTrack's `-V <command>` option runs a user-supplied shell
 * command template after each page is saved, with the literal text
 * "$0" in the template meant to stand for the saved file's name.
 * usercommand_exe() implements this by scanning the template
 * character by character, and whenever it sees "$0" it appends `file`
 * -- the saved page's name, derived directly from the crawled URL --
 * into a growing `temp` buffer VERBATIM, with no shell quoting or
 * escaping of any kind. The resulting `temp` string is then handed
 * straight to `system()`. Because the crawled site fully controls the
 * URL (and therefore the resulting save name), a page whose name
 * contains shell metacharacters -- `;`, backticks, `$(...)`, `&`,
 * quotes, spaces -- has those metacharacters interpreted by the shell
 * as command syntax rather than as a literal filename: a page saved
 * as `a;rm -rf ~;.html` runs `rm -rf ~` (in addition to whatever the
 * `-V` template itself invoked). Any site an --V-enabled mirror
 * crawls can therefore execute arbitrary commands on the machine
 * running httrack. Fixed by forking `sh -c <command> sh <name>` and
 * having "$0" expand only to the shell's own quoted-safe positional
 * parameter `$1` (or a context-aware quoted literal on Windows),
 * so the file name is passed as data and never re-parsed as shell
 * syntax.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIGSTK /* stand-in for the real BIGSTK stack-placement annotation */

static void strcatbuff(char *dst, const char *src) { strcat(dst, src); }

/* --- BEFORE (vulnerable) snippet begins --- */
static void usercommand_exe(const char *cmd, const char *file) {
  char BIGSTK temp[8192];
  size_t i;

  temp[0] = '\0';
  for (i = 0; cmd[i] != '\0'; i++) {
    if ((cmd[i] == '$') && (cmd[i + 1] == '0')) {
      strcatbuff(temp, file);   /* `file` pasted in verbatim -- no shell
                                 * quoting/escaping of any kind */
      i++;
    } else {
      char c[2];
      c[0] = cmd[i];
      c[1] = '\0';
      strcatbuff(temp, c);
    }
  }
  if (system(temp) == -1) {     /* CWE-78: shell metacharacters inside
                                 * `file` (attacker-controlled via the
                                 * crawled URL/save name) are interpreted
                                 * by the shell, not treated as data */
    fprintf(stderr, "can not spawn process\n");
  }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* -V "echo saved: $0" with a page whose save name was derived from
     * a crawled URL crafted to end the intended command and start a
     * new one. */
    const char *v_template = "echo saved: $0";
    const char *malicious_file_name = "a;touch /tmp/pwned;.html";

    usercommand_exe(v_template, malicious_file_name);
    return 0;
}
