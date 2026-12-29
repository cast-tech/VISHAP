/*
 * Repo: dovecot/core
 * Commit: bce90a4f190198d487ba686fbffd96c29954f2f8 ("doveadm: Fixed
 * double-free when using -F parameter")
 * CVE: none
 * Original file: src/doveadm/doveadm-mail.c
 * Original function: doveadm_cmd_ver2_to_mail_cmd_wrapper()
 *
 * Bug: dovecot's `struct istream *` is reference-counted
 * (i_stream_ref()/i_stream_unref(), the latter freeing the
 * underlying object once the refcount hits zero). When doveadm's
 * `-F <file>` option ("user-file") is used,
 * doveadm_cmd_ver2_to_mail_cmd_wrapper() aliases the command-line
 * argument parser's already-owned stream into the command context
 * with a plain pointer assignment:
 *     ctx->users_list_input = argv[i].value.v_istream;
 * -- i.e. `q = p;`, an alias of an existing reference -- WITHOUT
 * calling i_stream_ref() to take out a second, independent reference
 * for `ctx`. Both owners believe they hold a valid reference: the
 * argv/command-line-parameter cleanup code later calls
 * i_stream_unref() on `argv[i].value.v_istream` (`free(p)`), and
 * doveadm_mail_cmd_free() separately calls i_stream_unref() on
 * `ctx->users_list_input` (`free(q)`) during context teardown. Since
 * no extra reference was taken, the FIRST unref already drops the
 * refcount to zero and frees the stream; the SECOND unref (through
 * the other alias, on a different, later code path) then operates on
 * an already-freed object -- a double-free of the same
 * reference-counted allocation. Fixed by adding the missing
 * `i_stream_ref(ctx->users_list_input);` right after the alias
 * assignment, so each owner genuinely holds its own reference.
 */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef struct
{
	int refcount;
	char *name;
} istream_t;

static istream_t *i_stream_create(const char *name)
{
	istream_t *s = (istream_t *)malloc(sizeof(istream_t));
	s->refcount = 1;
	s->name = strdup(name);
	return s;
}

/* Mirrors dovecot's i_stream_unref(): decrements the refcount and
 * frees the object once it reaches zero. */
static void i_stream_unref(istream_t **s_ptr)
{
	istream_t *s = *s_ptr;
	if (s == NULL)
		return;
	if (--s->refcount == 0) {
		free(s->name);
		free(s);
	}
	*s_ptr = NULL;
}

typedef struct
{
	istream_t *v_istream; /* owned by the argv/parameter-parsing layer */
} doveadm_cmd_param;

typedef struct
{
	istream_t *users_list_input;
} doveadm_mail_cmd_context;

/* --- BEFORE (vulnerable) snippet begins --- */
static void doveadm_cmd_ver2_to_mail_cmd_wrapper(
		doveadm_mail_cmd_context *ctx, doveadm_cmd_param *argv, int argc)
{
	int i;
	for (i = 0; i < argc; i++) {
		/* "-F <file>" ("user-file"): alias the argv-owned stream
		 * into the context WITHOUT taking a second reference. */
		ctx->users_list_input = argv[i].v_istream; /* q = p; */
		/* CWE-415 (bonus alias shape): missing i_stream_ref() here */
	}
}
/* --- BEFORE (vulnerable) snippet ends --- */

/* Models the argv/command-line-parameter cleanup path, which frees
 * its own reference to each parsed stream argument. */
static void doveadm_cmd_params_free(doveadm_cmd_param *argv, int argc)
{
	int i;
	for (i = 0; i < argc; i++) {
		i_stream_unref(&argv[i].v_istream); /* free(p) */
	}
}

/* Models doveadm_mail_cmd_free(): frees the context's own reference
 * to users_list_input during command-context teardown. */
static void doveadm_mail_cmd_free(doveadm_mail_cmd_context *ctx)
{
	if (ctx->users_list_input != NULL)
		i_stream_unref(&ctx->users_list_input); /* free(q) */
}

int main(void)
{
	doveadm_cmd_param argv[1];
	doveadm_mail_cmd_context ctx = {0};

	argv[0].v_istream = i_stream_create("/etc/dovecot/userlist.txt");

	/* "doveadm ... -F /etc/dovecot/userlist.txt" */
	doveadm_cmd_ver2_to_mail_cmd_wrapper(&ctx, argv, 1);

	/* argv[] is torn down first (as the real dispatcher does once the
	 * command's run callback returns) ... */
	doveadm_cmd_params_free(argv, 1);

	/* ... then the mail command context is torn down -- but
	 * ctx->users_list_input is the SAME pointer that was already
	 * freed above, since no extra reference was ever taken. */
	doveadm_mail_cmd_free(&ctx);

	return 0;
}
