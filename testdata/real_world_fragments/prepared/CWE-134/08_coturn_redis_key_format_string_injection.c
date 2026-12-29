/*
 * Repo: coturn/coturn
 * Commit: 8fa38032bb4751e11e072d65a8eca3c06c950979 ("Fix format-string
 * injection via TURN USERNAME/REALM into Redis")
 * CVE: none formally assigned yet (GHSA-4g7c-p5wg-j4hp)
 * Original file: src/apps/relay/hiredis_libevent2.c
 * Original function: send_message_to_redis()
 *
 * Bug: send_message_to_redis() builds a Redis key string by embedding
 * the STUN USERNAME/REALM values of an authenticated TURN session (an
 * attacker-controlled string that only has to pass a permissive
 * is_secure_string() character-class check -- which does not reject
 * '%'). That key is concatenated into `rm.format` together with a
 * trailing literal "%s", and `rm.format` -- now containing whatever
 * printf-style conversion specifiers the attacker put in their
 * USERNAME/REALM -- is passed as the FORMAT STRING argument to
 * `redisAsyncCommand()` (a printf-style variadic function), while only
 * ONE variadic argument (`rm.arg`) is actually supplied. If the
 * attacker's USERNAME/REALM contains extra specifiers (e.g.
 * "user%s%x%n"), hiredis's internal vsnprintf-style formatting walks
 * past the single supplied argument in the va_list -- undefined
 * behavior that can crash the coturn relay process (denial of service
 * for every active TURN session sharing that process) or leak stack
 * memory into the value written to Redis. Fixed by passing
 * command/key/value strictly as DATA arguments to a fixed, constant
 * "%s %s %s" format string, so a '%' embedded in the key can never be
 * interpreted as a conversion specifier.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

typedef struct { int dummy; } redisAsyncContext;

/* Stand-in for hiredis's redisAsyncCommand(): a printf-style variadic
 * function, exactly like the real one, whose first non-fixed argument
 * is a FORMAT STRING. */
static int redisAsyncCommand(redisAsyncContext *ac, void *fn, void *privdata,
                              const char *format, ...)
{
    char out[1024];
    va_list ap;
    (void)ac; (void)fn; (void)privdata;
    va_start(ap, format);
    vsnprintf(out, sizeof(out), format, ap); /* reads however many args
                                               * `format`'s specifiers
                                               * claim -- may run past
                                               * the single real arg */
    va_end(ap);
    fprintf(stderr, "REDIS CMD: %s\n", out);
    return 0;
}

struct redis_message {
    char format[513];
    char arg[513];
};

/* --- BEFORE (vulnerable) snippet begins --- */
static void send_message_to_redis(redisAsyncContext *ac, void *e,
                                   const char *command, const char *key,
                                   const char *format, ...)
{
    struct redis_message rm;

    /* `key` embeds the peer-controlled TURN USERNAME/REALM verbatim. */
    snprintf(rm.format, sizeof(rm.format) - 3, "%s %s ", command, key);
    strcpy(rm.format + strlen(rm.format), "%s");

    va_list args;
    va_start(args, format);
    vsnprintf(rm.arg, sizeof(rm.arg) - 1, format, args);
    va_end(args);

    /* rm.format is attacker-influenced but used as a FORMAT STRING,
     * with only one variadic value (rm.arg) actually supplied. */
    if (redisAsyncCommand(ac, NULL, e, rm.format, rm.arg) != 0) {
        fprintf(stderr, "send_message_to_redis: Redis connection broken\n");
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    redisAsyncContext ac = { 0 };
    /* A malicious TURN client's USERNAME/REALM becomes part of `key`
     * here; "%x%n" specifiers with no backing arguments crash the
     * hiredis-style vsnprintf() inside redisAsyncCommand(). */
    const char *malicious_key =
        "turn/realm/example.com/user/pwned%s%x%n/allocation/1/status";

    send_message_to_redis(&ac, NULL, "set", malicious_key, "%s", "active");
    return 0;
}
