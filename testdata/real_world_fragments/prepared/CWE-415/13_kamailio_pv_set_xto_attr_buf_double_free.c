/*
 * Repo: kamailio/kamailio
 * Commit: d984ba4a6b9cc57e7084a87ca617a9d377659d25 ("pv: reset buf.s to
 * avoid double free on error for pv_set_xto_attr()")
 * CVE: none
 * Original file: src/modules/pv/pv_core.c
 * Original function: pv_set_xto_attr()
 *
 * Bug: pv_set_xto_attr() (used when a SIP-routing script assigns
 * $to.uri/$to.uri.domain/$to.display, etc.) pkg_malloc()s a scratch
 * buffer `buf.s` for the new header value. If a lump is successfully
 * created for it, ownership of `buf.s` transfers to the lump list
 * (insert_new_lump_after()) and it must NOT be freed here. Otherwise,
 * the function frees it itself:
 *     } else {
 *         if (buf.s != 0)
 *             pkg_free(buf.s);
 *     }
 * -- but in the BEFORE code this branch does not reset `buf.s` to
 * NULL afterwards. Execution then falls through to a SECOND,
 * independent block of logic that handles the "display name" case's
 * `buf_uri` (an angle-bracket-enclosing buffer built for the same
 * call). If *that* second block's del_lump()/insert_new_lump_after()
 * fails, it does `goto error;` -- and the shared `error:` label
 * unconditionally re-frees `buf.s`:
 *     error:
 *         if (buf.s != 0)
 *             pkg_free(buf.s);
 *         return -1;
 * Since `buf.s` still holds the same (already-freed, non-NULL)
 * pointer from the first block -- it was only cleared on the "lump
 * insertion succeeded" path, never on the "we freed it ourselves"
 * path -- this is a double pkg_free() of the same allocation,
 * corrupting Kamailio's private-memory allocator. Fixed by setting
 * `buf.s = NULL;` immediately after the first pkg_free(buf.s), so the
 * later `error:` label's `if (buf.s != 0)` check correctly skips it.
 */
#include <stdlib.h>
#include <string.h>

#define pkg_malloc malloc
#define pkg_free free

typedef struct
{
	int len;
	char *s;
} str;

/* Simulates del_lump()/insert_new_lump_after() bookkeeping just enough
 * to reach both freeing paths, matching the real function's control
 * flow (first block frees buf.s itself; second block's failure jumps
 * to the shared error: label that also frees buf.s). */
static int lump_insert_ok(int force_fail)
{
	return force_fail ? 0 : 1;
}

/* --- BEFORE (vulnerable) snippet begins --- */
static int pv_set_xto_attr_display(int fail_second_lump)
{
	str buf = {0, NULL};
	str buf_uri = {0, NULL};
	int llen = 5;		/* pretend a display-name lump needs deleting */
	int llen_uri = 8;	/* pretend an angle-bracket lump needs deleting */
	int l = 1;			/* pretend del_lump() for `buf` succeeded (l != 0) */

	buf.s = (char *)pkg_malloc(16);
	buf.len = 16;
	buf_uri.s = (char *)pkg_malloc(16);
	buf_uri.len = 16;

	/* First block: for this call, force the "no lump inserted" path,
	 * exactly like the real function does whenever
	 * insert_new_lump_after() isn't reached (e.g. buf.len == 0, or
	 * the "delete only" branch was taken upstream). */
	if (l != 0 && 0 /* buf.len > 0 is false on this path */) {
		/* (lump insertion branch -- not taken here) */
	} else {
		if (buf.s != 0) {
			pkg_free(buf.s);
			/* BUG: buf.s is NOT reset to NULL here */
		}
	}

	/* Second, independent block: builds/inserts buf_uri; deliberately
	 * fails on this call to reach the shared error: label. */
	if (llen_uri > 0) {
		if (!lump_insert_ok(fail_second_lump)) {
			goto error; /* del_lump() for buf_uri "failed" */
		}
	}
	if (buf_uri.s != 0) {
		pkg_free(buf_uri.s);
	}
	return 0;

error:
	/* CWE-415: buf.s still holds the pointer freed in the first
	 * block above -- it was never reset to NULL on that path. */
	if (buf.s != 0)
		pkg_free(buf.s);
	pkg_free(buf_uri.s); /* buf_uri was never freed on this path either */
	return -1;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	/* Force the second block's lump insertion to fail, driving
	 * execution through both the first block's pkg_free(buf.s) and
	 * the error: label's pkg_free(buf.s) -- a double free of the
	 * same pointer. */
	pv_set_xto_attr_display(1);
	return 0;
}
