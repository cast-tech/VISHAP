/*
 * Repo: weechat/weechat
 * Commit: 4fd122cd4e... ("irc: fix stack buffer overflow when
 * splitting a JOIN message with a large list of channels and keys",
 * GHSA-q2xg-9ggx-77mr)
 * CVE: none (GHSA advisory, no CVE assigned)
 * Original file: src/plugins/irc/irc-message.c
 * Original function: irc_message_split_join()
 *
 * Bug: irc_message_split_join() splits an outgoing/relayed IRC JOIN
 * command (channel list + key list) into multiple protocol-sized
 * messages, using two FIXED 16384-byte stack buffers:
 *
 *     char msg_to_send[16384], keys_to_add[16384];
 *     ...
 *     snprintf(msg_to_send, sizeof(msg_to_send), "%s%sJOIN",
 *              (host) ? host : "", (host) ? " " : "");
 *     ...
 *     // (each channel/key appended to msg_to_send/keys_to_add is
 *     //  individually bounds-checked against its OWN buffer's
 *     //  sizeof() before being strcat()-ed)
 *     ...
 *     if (length > length_no_channel) {
 *         strcat(msg_to_send, keys_to_add);      // <-- UNCHECKED
 *         irc_message_split_add(context, tags, msg_to_send, ...);
 *     }
 *
 * Every individual `strcat()` of a channel name into `msg_to_send`,
 * and of a key into `keys_to_add`, IS bounds-checked against that
 * buffer's own 16384-byte capacity. But the final flush --
 * `strcat(msg_to_send, keys_to_add)`, which happens both mid-loop
 * (when a batch is full) and once more after the loop -- checks
 * NEITHER buffer's remaining room NOR their COMBINED length before
 * concatenating the entire `keys_to_add` string onto whatever is
 * already in `msg_to_send`. If `msg_to_send` is already close to its
 * 16384-byte capacity (e.g. because `host` -- attacker/server-relayed
 * IRC message-prefix data -- is itself long, or because many
 * channel names were accumulated in one batch) and `keys_to_add` is
 * also non-trivially full, their combined length can exceed 16384 --
 * a CWE-121 stack buffer overflow. Fixed by replacing both fixed
 * arrays with WeeChat's dynamic-string helpers
 * (`weechat_string_dyn_alloc()` / `_dyn_concat()`), which grow as
 * needed instead of ever overflowing a fixed buffer.
 *
 * Verification: compiled and run under -fsanitize=address,undefined;
 * ASan reports "stack-buffer-overflow ... WRITE of size ..." into the
 * `msg_to_send` stack region at the final `strcat(msg_to_send,
 * keys_to_add);` call below, for a long `host` prefix combined with a
 * non-empty `keys_to_add` -- reproducing the same unchecked-combined-
 * length defect the GHSA advisory and fix target.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- BEFORE (vulnerable) snippet begins: src/plugins/irc/irc-message.c,
 * irc_message_split_join() (simplified to the two fixed buffers and
 * the unchecked final flush that constitute the actual defect) --- */
static void
irc_message_split_join_flush(const char *host, const char *keys_to_add_src)
{
    char msg_to_send[16384], keys_to_add[16384];

    snprintf(msg_to_send, sizeof(msg_to_send), "%s%sJOIN",
             (host) ? host : "", (host) ? " " : "");

    snprintf(keys_to_add, sizeof(keys_to_add), "%s", keys_to_add_src);

    /* CWE-121: the combined length of msg_to_send + keys_to_add is
     * never checked against sizeof(msg_to_send) before this strcat --
     * only each buffer's OWN accumulation was bounds-checked
     * individually, earlier, in the (omitted here) channel/key
     * accumulation loop. */
    strcat(msg_to_send, keys_to_add);

    printf("split message length=%zu\n", strlen(msg_to_send));
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* A long IRC message prefix ("host": nick!user@host, or similar
     * server-relayed data) leaves msg_to_send already close to its
     * 16384-byte capacity right after the initial snprintf(). */
    char *host = malloc(16376);
    memset(host, 'H', 16375);
    host[16375] = '\0';

    /* A non-empty accumulated key list -- exactly what keys_to_add
     * holds when the JOIN command included channel keys. */
    const char *keys_to_add_src = " key1,key2,key3,key4,key5";

    irc_message_split_join_flush(host, keys_to_add_src);

    free(host);
    return 0;
}
