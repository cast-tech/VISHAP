/*
 * Repo: rdkcentral/provisioning-and-management (RDK-B TR-181
 * middle-layer components)
 * Commit: 3caeccf82f2903e08ec987431629753a4db1348a ("RDKB-66685: Fix
 * for command injection in remote syslog configuration by validating
 * the Host value and using v_secure_system for safe syslogd
 * execution."), PR #359
 * CVE: none
 * Original files: source-arm/TR-181/board_sbapi/cosa_x_cisco_com_rlog_apis.c,
 * source/TR-181/middle_layer_src/cosa_x_cisco_com_rlog_dml.c
 * Original functions: RLog_Restart(), RLog_SetParamStringValue()
 *
 * Bug: the TR-181 data-model parameter
 * "Device.X_CISCO_COM_Diagnostics.Syslog.RemoteLog.Host" -- settable
 * remotely via TR-069/CWMP or the router's web UI -- is copied
 * verbatim into `conf->Host` by RLog_SetParamStringValue() with no
 * validation beyond an snprintf() length clamp. RLog_Restart() then
 * builds and runs a shell command line with vsystem() -- RDK-B's thin
 * wrapper that vsnprintf()s its format+args into a command buffer and
 * hands the result to system() -- embedding that attacker-settable
 * Host value unescaped as a %s conversion:
 *     err = vsystem("syslogd -l %d -R %s:%d -L", level, conf->Host,
 *                    conf->Port);
 * Any Host value containing shell metacharacters (`;`, backticks,
 * `$(...)`) therefore runs arbitrary commands as the CCSP process
 * that manages syslogd, when the device's "restart syslog" data-model
 * action is triggered. Fixed by adding RLog_IsValidHost() (accepting
 * only a literal IPv4/IPv6 address or an RFC 1035-style DNS hostname)
 * called from both the TR-181 setter and RLog_Restart(), and by
 * switching from vsystem() to v_secure_system(), which executes the
 * syslogd binary with its arguments passed as separate, non-shell-
 * interpreted parameters instead of one concatenated command string.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct
{
	char Host[256];
	int Port;
} COSA_DML_RLOG, *PCOSA_DML_RLOG;

/* Stand-in for RDK-B's vsystem(): builds a shell command line with
 * vsnprintf() and executes it with system(), exactly like the real
 * helper used throughout the CCSP TR-181 codebase. */
static int vsystem(const char *fmt, ...)
{
	char cmd[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	fprintf(stderr, "[vsystem] %s\n", cmd);
	return system(cmd);
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int RLog_Restart(PCOSA_DML_RLOG conf)
{
	int level = 6; /* syslog level, unrelated to the bug */
	int err = 0;

	if (conf->Host[0] != '\0') {
		if (conf->Port == 0 || conf->Port > 65535) {
			/* CWE-78: `conf->Host` comes straight from the
			 * TR-181 "RemoteLog.Host" parameter, settable over
			 * TR-069/WebUI, and is spliced unescaped into a
			 * shell command line. */
			err = vsystem("syslogd -l %d -R %s -L", level, conf->Host);
		} else {
			err = vsystem(
					"syslogd -l %d -R %s:%d -L", level, conf->Host, conf->Port);
		}
	} else {
		err = vsystem("syslogd -l %d", level);
	}
	return err;
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* Models RLog_SetParamStringValue()'s "Host" case: length-clamped,
 * but not content-validated, before the fix. */
static int RLog_SetHost(PCOSA_DML_RLOG conf, const char *sValue)
{
	if (strlen(sValue) >= sizeof(conf->Host)) {
		return 0;
	}
	snprintf(conf->Host, sizeof(conf->Host), "%s", sValue);
	return 1;
}

int main(void)
{
	COSA_DML_RLOG conf = {0};

	/* A remote-management client (TR-069 ACS session or WebUI) sets
	 * Device.X_CISCO_COM_Diagnostics.Syslog.RemoteLog.Host to a value
	 * containing shell metacharacters. */
	RLog_SetHost(&conf, "127.0.0.1; touch /tmp/rdkb_pwned #");
	conf.Port = 514;

	RLog_Restart(&conf);
	return 0;
}
