/*
 * Repo: dovecot/core
 * Commit: 975ed4baf5fabe2c063c8dd1b9140f6d263797c9 ("Compile with
 * -Wformat-nonliteral now. Found a format string bug with it :(")
 * CVE: none
 * Original file: src/lib-storage/index/index-storage.c
 * Original function: mail_storage_set_index_error()
 *
 * Bug: mail_storage_set_error() is a printf-style variadic function,
 * `void mail_storage_set_error(MailStorage *storage, const char *fmt,
 * ...)`, which formats `fmt`/`...` with `i_strdup_vprintf()`. The
 * BEFORE code in mail_storage_set_index_error() builds the error
 * message text itself with t_strconcat() -- splicing in the IMAP
 * client-supplied mailbox name, `ibox->box.name` -- and passes that
 * ALREADY-BUILT string as the FORMAT STRING argument, with no
 * variadic arguments to match any conversion specifiers it might
 * contain:
 *     mail_storage_set_error(ibox->box.storage, t_strconcat(
 *         "Timeout while waiting for lock to index of mailbox ",
 *         ibox->box.name, NULL));
 * An IMAP client that SELECTs/CREATEs a mailbox whose name contains a
 * literal '%' (IMAP mailbox names are largely free-form UTF-7-encoded
 * strings) can, if that mailbox's index subsequently hits a lock
 * timeout, trigger i_strdup_vprintf() to interpret those bytes as
 * conversion specifiers against a va_list the caller never populated
 * -- undefined behavior, a crash, or disclosure of stack/register
 * contents formatted into the resulting "error" string, which is
 * itself later surfaced back to IMAP clients (e.g. as a tagged NO/BAD
 * response). The bug was caught by simply turning on
 * `-Wformat-nonliteral`. Fixed by making the format string a
 * compile-time literal with an explicit `%s` and passing
 * `ibox->box.name` as its own argument.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct
{
	char *error;
} MailStorage;

typedef struct
{
	struct
	{
		MailStorage *storage;
		char name[256];
	} box;
} IndexMailbox;

typedef enum { MAIL_INDEX_ERROR_INDEX_LOCK_TIMEOUT,
	MAIL_INDEX_ERROR_MAILBOX_LOCK_TIMEOUT, MAIL_INDEX_ERROR_NONE } index_err_t;

/* Mirrors the real mail_storage_set_error(): a printf-style variadic
 * function that formats `fmt`/`...` with vsnprintf-family semantics
 * (i_strdup_vprintf() in the original). */
static void mail_storage_set_error(MailStorage *storage, const char *fmt, ...)
{
	char buf[256];
	va_list va;

	free(storage->error);
	va_start(va, fmt);
	vsnprintf(buf, sizeof(buf), fmt, va);
	va_end(va);
	storage->error = strdup(buf);
}

/* Minimal stand-in for t_strconcat(): concatenates its NULL-terminated
 * string arguments into one heap buffer, exactly as dovecot's real
 * helper does. */
static char *my_strconcat(const char *a, const char *b)
{
	size_t len = strlen(a) + strlen(b) + 1;
	char *out = malloc(len);
	snprintf(out, len, "%s%s", a, b);
	return out;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int mail_storage_set_index_error(IndexMailbox *ibox, index_err_t err)
{
	switch (err) {
	case MAIL_INDEX_ERROR_INDEX_LOCK_TIMEOUT:
		/* CWE-134: the concatenated string -- which embeds the
		 * IMAP-client-supplied mailbox name `ibox->box.name` --
		 * is passed as the FORMAT STRING, with no arguments to
		 * satisfy any '%' conversions it might contain. */
		mail_storage_set_error(ibox->box.storage, my_strconcat(
				"Timeout while waiting for lock to index of mailbox ",
				ibox->box.name));
		break;
	case MAIL_INDEX_ERROR_MAILBOX_LOCK_TIMEOUT:
		mail_storage_set_error(ibox->box.storage, my_strconcat(
				"Timeout while waiting for lock to mailbox ",
				ibox->box.name));
		break;
	default:
		break;
	}
	return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	MailStorage storage = {0};
	IndexMailbox ibox;
	ibox.box.storage = &storage;

	/* An IMAP client SELECTs/CREATEs a mailbox whose (UTF-7-encoded,
	 * otherwise free-form) name embeds '%' conversion specifiers. */
	snprintf(ibox.box.name, sizeof(ibox.box.name),
			"INBOX.%s%s%s%s%s%s%s%s", "%s", "%s", "%s", "%s", "%s", "%s",
			"%s", "%s");

	mail_storage_set_index_error(&ibox, MAIL_INDEX_ERROR_INDEX_LOCK_TIMEOUT);

	printf("resulting error string: %s\n", storage.error ? storage.error : "(null)");

	free(storage.error);
	return 0;
}
