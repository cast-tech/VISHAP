/*
 * Repo: kamailio/kamailio
 * Commit: 97985752afa4fc1e80e3fc5daf70a11266145b29 ("pv_headers: Fix
 * memory leak in pv_headers")
 * CVE: none
 * Original file: src/modules/pv_headers/pvh_xavp.c
 * Original function: pvh_set_parsed()
 *
 * Bug: pvh_set_parsed() shm_malloc()s a `xavp_c_data_t *c_data`
 * struct, then calls pvh_merge_uri(), which may itself shm_malloc() a
 * string into `c_data->value.s` before failing. On failure the
 * function jumps to the `err:` label. The BEFORE code's `err:` label
 * is literally:
 *     err:
 *         // how can I call?? pvh_xavi_free_data(c_data, shm_free);
 *         return NULL;
 * -- a stale, commented-out cleanup call and nothing else: neither
 * `c_data->value.s` nor `c_data` itself is ever released, so every
 * failure of pvh_merge_uri() (e.g. a malformed SIP URI being written
 * into a header via the pv_headers module's x_hdr pseudo-variable)
 * leaks the shm_malloc()'d struct, plus any string pvh_merge_uri()
 * had already attached to it. Kamailio's shared-memory pool is
 * shared and refilled only at process (re)start, so on a busy proxy
 * this leak is attacker-triggerable per malformed request and
 * eventually exhausts shm and crashes the process. Fixed by
 * explicitly freeing `c_data->value.s` (if set) and then `c_data`
 * itself before returning NULL.
 */
#include <stdlib.h>
#include <string.h>

/* Stand-ins for Kamailio's shared-memory allocator wrappers. */
#define shm_malloc malloc
#define shm_free free

typedef struct
{
	int len;
	char *s;
} str;

typedef struct
{
	str value;
	int type;
} xavp_c_data_t;

/* Models pvh_merge_uri(): allocates c_data->value.s from shm, then can
 * still fail afterwards (e.g. because the merged URI is malformed),
 * returning < 0 while leaving the partially-built c_data allocated. */
static int pvh_merge_uri(const char *cur, const char *new_uri,
		xavp_c_data_t *c_data)
{
	size_t len = strlen(new_uri);
	c_data->value.s = (char *)shm_malloc(len + 1);
	if (c_data->value.s == NULL) {
		return -1;
	}
	memcpy(c_data->value.s, new_uri, len + 1);
	c_data->value.len = (int)len;

	/* Simulate a downstream validation failure on a malformed
	 * merged URI (the real function fails here for a variety of
	 * SIP-URI-parsing reasons). */
	if (strstr(new_uri, "sip:") == NULL) {
		return -1;
	}
	return 0;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static xavp_c_data_t *pvh_set_parsed(const char *cur, const char *new_uri)
{
	xavp_c_data_t *c_data = NULL;

	c_data = (xavp_c_data_t *)shm_malloc(sizeof(xavp_c_data_t));
	if (c_data == NULL) {
		return NULL;
	}
	memset(c_data, 0, sizeof(xavp_c_data_t));

	if (pvh_merge_uri(cur, new_uri, c_data) < 0) {
		goto err;
	}

	return c_data;

err:
	/* how can I call?? pvh_xavi_free_data(c_data, shm_free); */
	return NULL; /* CWE-401: leaks c_data, and c_data->value.s if set */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	/* A malformed target URI (no "sip:" scheme) drives pvh_merge_uri()
	 * into its failure path after it has already shm_malloc()'d
	 * c_data->value.s -- both that string and the c_data struct
	 * itself are leaked. */
	xavp_c_data_t *result = pvh_set_parsed("sip:a@b", "not-a-sip-uri");
	(void)result; /* NULL: pvh_set_parsed() failed, as designed */

	return 0;
}
