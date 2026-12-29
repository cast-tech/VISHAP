/*
 * Repo: signalwire/freeswitch
 * Commit: 11a8218db0... ("potential format string exploits (warning:
 * format not a string literal and no format arguments)")
 * CVE: none
 * Original file: src/mod/event_handlers/mod_event_socket/mod_event_socket.c
 * Original function: parse_command() ("getvar" command handling)
 *
 * Bug: FreeSWITCH's Event Socket protocol lets a connected client
 * (authenticated via a shared password, but not otherwise sandboxed
 * from the values it can read) send `getvar <name>` to fetch a
 * channel variable's value:
 *
 *     } else if (!strncasecmp(cmd, "getvar", 6)) {
 *         char *arg;
 *         char *val = "";
 *         if ((arg = strchr(cmd, ' '))) {
 *             *arg++ = '\0';
 *             if (!(val = switch_channel_get_variable(channel, arg)))
 *                 val = "";
 *         }
 *         snprintf(reply, reply_len, val);
 *
 * Channel variables routinely carry content that ultimately traces
 * back to the REMOTE CALL PARTY -- SIP header values (Caller-ID
 * display name, From/To, custom SIP headers copied into channel
 * vars by the dialplan), RTP/SDP-derived fields, etc. `val` -- that
 * variable's value -- is passed as `snprintf()`'s FORMAT STRING
 * argument, not as data. A remote caller who can influence a channel
 * variable's content to contain `%s`/`%x`/`%n` conversions gets those
 * conversions applied against `snprintf()`'s (non-existent) variadic
 * arguments -- reading adjacent stack memory into the socket reply, or
 * crashing/corrupting memory via `%n` -- a classic CWE-134
 * uncontrolled format string. Fixed by passing the value as DATA,
 * `snprintf(reply, reply_len, "%s", val);` (this commit fixed the
 * identical pattern -- a value used directly as a format string --
 * across half a dozen call sites in mod_event_socket, mod_sofia,
 * mod_dingaling, mod_conference, and switch_ivr.c).
 *
 * Verification: compiled and run under -fsanitize=address,undefined
 * with -Wno-format-security (the real bug is a deliberately
 * non-literal format argument, which modern compilers flag by
 * default); the channel-variable value's `%s` conversion has no
 * corresponding variadic argument, so snprintf() treats whatever
 * garbage value is sitting in that argument slot as a `char *` and
 * dereferences it -- ASan reports "SEGV on unknown address" inside
 * snprintf()'s internal strlen(), a crash directly caused by treating
 * attacker-influenced data as a format string.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Simplified stand-in for looking up a channel variable whose value
 * ultimately derives from remote-call-party-controlled SIP/RTP data
 * (Caller-ID display name, custom SIP headers copied into channel
 * variables by the dialplan, etc). */
static const char *
switch_channel_get_variable_stub(const char *varname)
{
    (void) varname;
    /* A caller-controlled Caller-ID/display-name value smuggling
     * printf conversions -- exactly the class of value FreeSWITCH's
     * "getvar" command would return verbatim. */
    return "Attacker %x %x %x %x %s Name";
}

/* --- BEFORE (vulnerable) snippet begins:
 * mod_event_socket.c, parse_command() "getvar" handling --- */
static void
handle_getvar_command(char *cmd, char *reply, size_t reply_len)
{
    char *arg;
    char *val = "";

    if ((arg = strchr(cmd, ' '))) {
        *arg++ = '\0';
        if (!(val = (char *) switch_channel_get_variable_stub(arg)))
            val = "";
    }

    /* CWE-134: val (a channel-variable value that can carry
     * remote-call-party-controlled content) is used as snprintf()'s
     * FORMAT STRING, not as data. */
    snprintf(reply, reply_len, val);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    char cmd[] = "getvar effective_caller_id_name";
    char reply[256];

    handle_getvar_command(cmd, reply, sizeof(reply));

    printf("reply=\"%s\"\n", reply);
    return 0;
}
