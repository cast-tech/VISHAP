/*
 * Repo: kamailio/kamailio
 * Commit: 6e9ea661aeef439a91853068d6a1ac118ee6f9f0 ("ims_registrar_pcscf:
 * fix uninitialized memory in pcscf_unregister()")
 * CVE: none
 * Original file: src/modules/ims_registrar_pcscf/service_routes.c
 * Original function: pcscf_unregister()
 *
 * Bug: pcscf_unregister() declares two `struct pcontact_info` locals,
 * `ci` (used later to update a matched contact) and `search_ci` (used
 * to look the contact up). The BEFORE code has a copy-paste typo: it
 * memset()s `ci` to zero TWICE and never memset()s `search_ci` at
 * all:
 *     memset(&ci, 0, sizeof(struct pcontact_info));
 *     pcontact_info_t search_ci;
 *     memset(&ci, 0, sizeof(struct pcontact_info));   // typo: &ci again
 * The function then explicitly sets only SOME of `search_ci`'s fields
 * (received_host, received_port, received_proto, searchflag, via_host,
 * via_port, via_prot, aor, reg_state) before passing `&search_ci` to
 * ul.get_pcontact() for the actual contact lookup. Any fields of
 * `struct pcontact_info` that pcscf_unregister() does not explicitly
 * set (padding, and any struct members added over time that this
 * function was never updated to populate) retain whatever garbage was
 * on the stack, and get_pcontact()'s internal matching logic reads
 * `search_ci` in full -- an uninitialized-stack-memory read that can
 * produce nondeterministic contact-matching behavior (wrong contact
 * matched or missed) or, if an unset field happens to be a `str`
 * pointer/length pair read as a match key, a wild pointer
 * dereference. Fixed by the one-character-class fix
 * `memset(&search_ci, 0, sizeof(struct pcontact_info));`.
 */
#include <string.h>
#include <stdio.h>

typedef struct
{
	int len;
	char *s;
} str;

typedef struct
{
	str received_host;
	int received_port;
	int received_proto;
	int searchflag;
	str via_host;
	int via_port;
	int via_prot;
	str aor;
	int reg_state;
	/* Fields intentionally never set by pcscf_unregister(), matching
	 * the real (larger) struct pcontact_info -- left as garbage
	 * unless the whole struct is zeroed first. */
	str instance;
	int q_flag;
} pcontact_info_t;

struct pcontact
{
	str aor;
};

/* Models ul.get_pcontact(): a real matching function would read every
 * field of `search_ci`, including ones the caller never set -- e.g.
 * `instance`, used here as a stand-in for "some field the caller
 * forgot to populate but the lookup code still consults". */
static int get_pcontact(pcontact_info_t *search_ci, struct pcontact **out)
{
	static struct pcontact found = {{0, NULL}};
	found.aor = search_ci->aor;

	if (search_ci->instance.len != 0) {
		/* Reads through whatever garbage pointer `instance.s` holds
		 * when search_ci was never zeroed. */
		printf("instance hint: %.*s\n", search_ci->instance.len,
				search_ci->instance.s);
	}
	*out = &found;
	return 0;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int pcscf_unregister(str *uri, str *received_host, int received_port)
{
	int result = -1;
	struct pcontact *pcontact;
	pcontact_info_t ci;
	memset(&ci, 0, sizeof(pcontact_info_t));

	pcontact_info_t search_ci;
	memset(&ci, 0, sizeof(pcontact_info_t)); /* CWE-457: typo -- &ci
												 * again, search_ci is
												 * left uninitialized */

	search_ci.received_host = *received_host;
	search_ci.received_port = received_port;
	search_ci.received_proto = 0;
	search_ci.searchflag = 1;
	search_ci.via_host = *received_host;
	search_ci.via_port = received_port;
	search_ci.via_prot = search_ci.received_proto;
	search_ci.aor = *uri;
	search_ci.reg_state = 0;
	/* search_ci.instance and search_ci.q_flag are never assigned */

	if (get_pcontact(&search_ci, &pcontact) == 0) {
		ci.reg_state = 1;
		result = 1;
	}
	return result;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	str uri = {11, "sip:a@b.co"};
	str host = {9, "127.0.0.1"};

	pcscf_unregister(&uri, &host, 5060);
	return 0;
}
