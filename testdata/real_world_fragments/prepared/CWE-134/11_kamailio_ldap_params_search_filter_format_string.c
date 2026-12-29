/*
 * Repo: kamailio/kamailio
 * Commit: 578ae4c9f3d3cc5948d5ec336f07472b0430c141 ("ldap: improve
 * parameter parsing in ldap_params_search"), merged via PR #4899
 * CVE: none
 * Original file: src/modules/ldap/ldap_api_fn.c
 * Original functions: ldap_url_search(), ldap_params_search()
 *
 * Bug: ldap_url_search() parses an "ldap://" URL (`_ldap_url`, which
 * may originate from SIP-message-derived or config-driven data passed
 * into Kamailio's LDAP API) with ldap_url_parse(), obtaining an
 * LDAPURLDesc whose `lud_filter` field is the URL's filter component
 * -- taken essentially verbatim from the URL text. The BEFORE code
 * then forwards that filter straight into ldap_params_search() as its
 * variadic `_filter` argument:
 *     rc = ldap_params_search(_ld_result_count, ludp->lud_host,
 *              ludp->lud_dn, ludp->lud_scope, ludp->lud_attrs,
 *              ludp->lud_filter);
 * ldap_params_search() in turn treats that argument as a printf-style
 * FORMAT STRING:
 *     va_start(filter_vars, _filter);
 *     rc = vsnprintf(filter_str, LDAP_MAX_FILTER_LEN, _filter,
 *                     filter_vars);
 * -- with no corresponding varargs ever supplied by this call site (no
 * extra arguments follow `ludp->lud_filter`). If the LDAP filter text
 * embedded in the URL contains `%` conversion specifiers (e.g.
 * `%s`, `%n`), vsnprintf() interprets them and reads whatever
 * uninitialized/out-of-bounds va_list data happens to be on the stack
 * for the missing arguments -- undefined behavior, information
 * disclosure, or a crash. Fixed by inserting a literal "%s" format and
 * passing the filter as its argument instead:
 *     rc = ldap_params_search(..., "%s", ludp->lud_filter);
 * so the filter text is always treated as plain data, never as a
 * format string.
 */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

#define LDAP_MAX_FILTER_LEN 512

typedef struct
{
	char *lud_host;
	char *lud_dn;
	int lud_scope;
	char **lud_attrs;
	char *lud_filter;
} LDAPURLDesc;

/* Stand-in for lds_search(): the eventual real LDAP search call. */
static int lds_search(const char *name, const char *dn, int scope,
		const char *filter, char **attrs, void *unused, int *count, int *rc)
{
	(void)name;
	(void)dn;
	(void)scope;
	(void)attrs;
	(void)unused;
	fprintf(stderr, "LDAP search with filter: %s\n", filter ? filter : "(null)");
	*count = 0;
	*rc = 0;
	return 0;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int ldap_params_search(int *_ld_result_count, char *_lds_name,
		char *_dn, int _scope, char **_attrs, char *_filter, ...)
{
	int rc;
	static char filter_str[LDAP_MAX_FILTER_LEN];
	char *filter_ptr = NULL;
	va_list filter_vars;

	if (_filter) {
		/* CWE-134: `_filter` is used directly as the FORMAT STRING for
		 * vsnprintf(), yet callers such as ldap_url_search() (below)
		 * pass externally-derived text as `_filter` with NO variadic
		 * arguments to satisfy any '%' specifiers it might contain. */
		va_start(filter_vars, _filter);
		rc = vsnprintf(filter_str, (size_t)LDAP_MAX_FILTER_LEN, _filter,
				filter_vars);
		va_end(filter_vars);

		if (rc < 0 || rc >= LDAP_MAX_FILTER_LEN) {
			return -1;
		}
		filter_ptr = filter_str;
	}

	{
		int dummy_rc = 0;
		int dummy_count = 0;
		lds_search(_lds_name, _dn, _scope, filter_ptr, _attrs, NULL,
				_ld_result_count ? _ld_result_count : &dummy_count,
				&dummy_rc);
	}
	return 0;
}

static int ldap_url_search(char *_ldap_url, int *_ld_result_count)
{
	/* Models ldap_url_parse(): in the real code the filter component
	 * of the URL text ends up in ludp->lud_filter essentially
	 * unmodified. An "ldap://host/dn?attrs?scope?filter" URL has the
	 * filter as its last '?'-separated component. */
	static LDAPURLDesc ludp_storage;
	LDAPURLDesc *ludp = &ludp_storage;
	char *filter_start = strrchr(_ldap_url, '?');

	ludp->lud_host = "ldap.example.org";
	ludp->lud_dn = "dc=example,dc=org";
	ludp->lud_scope = 0;
	ludp->lud_attrs = NULL;
	ludp->lud_filter = filter_start ? filter_start + 1 : "(objectClass=*)";

	/* --- BEFORE (vulnerable) call site --- */
	return ldap_params_search(_ld_result_count, ludp->lud_host, ludp->lud_dn,
			ludp->lud_scope, ludp->lud_attrs, ludp->lud_filter);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	int count = 0;
	/* An LDAP URL whose filter component embeds '%' conversion
	 * specifiers with no corresponding arguments -- e.g. built from
	 * attacker-influenced routing/config data fed into an
	 * "ldap://" URL string. */
	char url[] = "ldap://ldap.example.org/dc=example,dc=org??sub?"
				 "(uid=%s%s%s%s%s%s%s%s)";

	ldap_url_search(url, &count);
	return 0;
}
