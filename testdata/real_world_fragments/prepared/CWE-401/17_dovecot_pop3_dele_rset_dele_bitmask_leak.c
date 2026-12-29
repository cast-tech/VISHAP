/*
 * Repo: dovecot/core
 * Commit: f2e150981e481088d6c4d4c3a291d926125413b4 ("pop3: Fix memory
 * leak when using DELE+RSET+DELE")
 * CVE: none
 * Original files: src/pop3/pop3-client.c, src/pop3/pop3-client.h,
 * src/pop3/pop3-commands.c
 * Original functions: cmd_dele(), cmd_rset()
 *
 * Bug: the POP3 server tracks deleted messages with a heap-allocated
 * bitmask, `client->deleted_bitmask`, and a separate boolean flag,
 * `client->deleted`, that is supposed to mirror whether that bitmask
 * is currently allocated. cmd_dele() (handling the POP3 "DELE"
 * command) only allocates the bitmask when the flag says none exists
 * yet:
 *     if (!client->deleted) {
 *         client->deleted_bitmask = i_malloc(MSGS_BITMASK_SIZE(client));
 *         client->deleted = TRUE;
 *     }
 * cmd_rset() (handling "RSET") clears the deletion marks but, in the
 * BEFORE code, only resets the FLAG -- it does not free the bitmask,
 * just memset()s its contents back to zero and keeps the allocation
 * (intending it to be reused):
 *     if (client->deleted) {
 *         client->deleted = FALSE;
 *         memset(client->deleted_bitmask, 0, MSGS_BITMASK_SIZE(client));
 *     }
 * Since RSET resets `client->deleted` to FALSE while leaving
 * `deleted_bitmask` still pointing at the old, still-allocated
 * buffer, the NEXT "DELE" command sees `!client->deleted` as true
 * again and unconditionally does `client->deleted_bitmask =
 * i_malloc(...)` -- overwriting the pointer to the old (never freed)
 * allocation with a brand-new one. Any POP3 client that issues
 * DELE, then RSET, then DELE again (entirely ordinary client
 * behavior, or trivially repeatable by a malicious client in a loop)
 * leaks the intermediate bitmask allocation every time. Fixed by
 * dropping the separate `deleted` flag entirely and using
 * `deleted_bitmask == NULL` as the single source of truth, with
 * cmd_rset() calling `i_free(client->deleted_bitmask)` (which also
 * NULLs the pointer) instead of merely memset()ing it.
 */
#include <stdlib.h>
#include <string.h>

#define CHAR_BIT_ 8
#define MSGS_BITMASK_SIZE(messages_count) (((messages_count) + 7) / 8)

typedef struct
{
	unsigned char *deleted_bitmask;
	int deleted; /* BEFORE: a separate flag, out of sync with the
					allocation state of deleted_bitmask */
	unsigned int messages_count;
} pop3_client_t;

/* --- BEFORE (vulnerable) snippet begins --- */
static void cmd_dele(pop3_client_t *client, unsigned int msgnum)
{
	if (!client->deleted) {
		/* CWE-401: overwrites deleted_bitmask unconditionally
		 * whenever `deleted` is FALSE -- including right after
		 * cmd_rset() below has already left a still-allocated
		 * buffer behind. */
		client->deleted_bitmask =
				(unsigned char *)malloc(MSGS_BITMASK_SIZE(client->messages_count));
		memset(client->deleted_bitmask, 0, MSGS_BITMASK_SIZE(client->messages_count));
		client->deleted = 1;
	}
	client->deleted_bitmask[msgnum / CHAR_BIT_] |= (unsigned char)(1 << (msgnum % CHAR_BIT_));
}

static void cmd_rset(pop3_client_t *client)
{
	if (client->deleted) {
		client->deleted = 0;
		/* Only clears the bitmask's CONTENTS -- the allocation
		 * itself is kept (meant to be reused), but nothing tracks
		 * that "deleted_bitmask is still a live allocation" once
		 * `deleted` flips back to FALSE. */
		memset(client->deleted_bitmask, 0, MSGS_BITMASK_SIZE(client->messages_count));
	}
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	pop3_client_t client = {0};
	client.messages_count = 100;

	/* An ordinary POP3 session: DELE 1, RSET, DELE 1 again -- fully
	 * valid protocol usage, trivially repeatable in a loop by any
	 * connected client. */
	cmd_dele(&client, 0);  /* allocates deleted_bitmask (1st alloc) */
	cmd_rset(&client);     /* clears contents, but does NOT free it */
	cmd_dele(&client, 0);  /* leaks the 1st alloc, replaces the pointer
							   with a 2nd allocation */

	free(client.deleted_bitmask); /* only the 2nd allocation is ever freed */
	return 0;
}
