/*
 * Repo: asterisk/asterisk
 * Commit: 1bf3dfffd7f98f7259c04e3276c2f9ef1704eba7 ("AST-2017-006: Fix
 * app_minivm application MinivmNotify command injection"),
 * ASTERISK-27103
 * CVE: none confirmed via MITRE lookup (tracked only as Asterisk's own
 * security advisory AST-2017-006 / issue ASTERISK-27103; several
 * nearby 2017 Asterisk CVE numbers were checked against
 * cveawg.mitre.org and each describes an unrelated bug, so no CVE ID
 * is claimed here)
 * Original file: apps/app_minivm.c
 * Original function: run_externnotify()
 *
 * Bug: when a MiniVoiceMail account has an `externnotify` script
 * configured, run_externnotify() is called on every new voicemail to
 * notify that script. The BEFORE code assembles ONE shell command
 * line with snprintf(), embedding the caller's SIP Caller-ID name and
 * number -- attacker-controlled: an inbound caller sets these via
 * their own SIP `From` header display-name/user part -- unescaped:
 *     snprintf(arguments, sizeof(arguments), "%s %s@%s %s %s&",
 *         externnotify, vmu->username, vmu->domain,
 *         callerid_name, callerid_number);
 *     ast_safe_system(arguments);
 * `ast_safe_system()` runs its argument through `/bin/sh -c`. Since
 * `callerid_name`/`callerid_number` are spliced into that single
 * command string with no escaping, a caller who sets their Caller-ID
 * name to something like `Bob; touch /tmp/pwned;` causes Asterisk to
 * execute arbitrary shell commands as the Asterisk process whenever
 * they leave a voicemail. Fixed by building an argv[] array (script
 * path, recipient, caller-ID name, caller-ID number as SEPARATE
 * elements) and calling the new ast_safe_execvp() helper, which
 * execvp()s the script directly -- no shell ever parses the
 * caller-supplied strings.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stand-in for Asterisk's ast_safe_system(): forks and runs the given
 * command line through a shell, exactly like the real helper
 * (ultimately system()-based). */
static int ast_safe_system(const char *cmd)
{
	fprintf(stderr, "[ast_safe_system] %s\n", cmd);
	return system(cmd);
}

typedef struct
{
	char username[64];
	char domain[64];
	char externnotify[128];
} minivm_account;

/* --- BEFORE (vulnerable) snippet begins --- */
static void run_externnotify(const minivm_account *vmu,
		const char *callerid_name, const char *callerid_number)
{
	char arguments[512];

	if (vmu->externnotify[0] == '\0') {
		return;
	}

	/* CWE-78: `callerid_name`/`callerid_number` come straight from
	 * the caller's SIP Caller-ID -- fully attacker-controlled -- and
	 * are embedded unescaped into a single shell command line. */
	snprintf(arguments, sizeof(arguments), "%s %s@%s %s %s&",
			vmu->externnotify, vmu->username, vmu->domain,
			callerid_name ? callerid_name : "",
			callerid_number ? callerid_number : "");

	ast_safe_system(arguments);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	minivm_account vmu;
	strcpy(vmu.username, "alice");
	strcpy(vmu.domain, "pbx.example.org");
	strcpy(vmu.externnotify, "/usr/local/bin/notify.sh");

	/* An inbound caller sets a malicious SIP Caller-ID name,
	 * e.g. via a crafted INVITE's From header display-name. */
	run_externnotify(&vmu, "Bob; touch /tmp/asterisk_pwned #", "5551234567");

	return 0;
}
