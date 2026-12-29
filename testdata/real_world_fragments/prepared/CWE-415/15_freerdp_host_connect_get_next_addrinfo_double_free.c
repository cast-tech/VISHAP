/*
 * Repo: FreeRDP/FreeRDP
 * Commit: 48197426444b7b3587874b5eae175af1113beab8
 *   ("[core,tcp] freerdp_host_connect fix double free" -- "let
 *   freerdp_host_connect clean up resources, get_next_addrinfo only
 *   flags success or error")
 * CVE: none
 * Original file: libfreerdp/core/tcp.c
 * Original functions: get_next_addrinfo(), freerdp_host_connect()
 *
 * Bug: freerdp_host_connect() resolves the target host to a
 * `struct addrinfo*` list (`result`) and hands it to the helper
 * get_next_addrinfo() to pick the first entry matching the configured
 * address family:
 *
 *     const int rc = get_next_addrinfo(context, result, &addr, ...);
 *     if (rc < 0)
 *         goto fail;
 *     ...
 *   fail:
 *     freeaddrinfo(result);
 *
 * get_next_addrinfo() takes the SAME list by value as `input` and, on
 * its own failure path (no entry of the requested family found),
 * frees it there too:
 *
 *     static int get_next_addrinfo(..., struct addrinfo* input, ...) {
 *         ...
 *       fail:
 *         freerdp_set_last_error_if_not(context, errorCode);
 *         freeaddrinfo(input);
 *         *result = NULL;
 *         return -1;
 *     }
 *
 * Since `input` is a plain by-value copy of the caller's `result`
 * pointer, get_next_addrinfo() freeing it cannot NULL out the
 * caller's own `result` variable. When get_next_addrinfo() returns
 * -1, freerdp_host_connect() takes its OWN `goto fail;` and calls
 * `freeaddrinfo(result);` again on the exact same, already-freed
 * `addrinfo` list -- a double free reachable simply by DNS resolution
 * succeeding but yielding no address of the configured family (e.g.
 * ForceIPvX=6 against a host with only A records). Fixed by making
 * get_next_addrinfo() purely report success/failure and moving all
 * `freeaddrinfo()` calls into freerdp_host_connect(), the sole owner.
 * Fragment note: `freeaddrinfo()` is modeled as a thin wrapper directly
 * over `free()` on a toy `addrinfo`-like node (mirroring how a real
 * platform `freeaddrinfo()` releases the underlying allocation), so
 * that calling it twice on the same list is a genuine, ASan-visible
 * double free rather than a merely-simulated one.
 */
#include <stdlib.h>
#include <stdio.h>

typedef struct addrinfo_stub {
    int ai_family;
    struct addrinfo_stub *ai_next;
} addrinfo_stub;

static addrinfo_stub *make_addrinfo(void)
{
    addrinfo_stub *p = malloc(sizeof(*p));
    p->ai_family = 2; /* AF_INET */
    p->ai_next = NULL;
    return p;
}

/* freeaddrinfo() stand-in: releases the underlying allocation for
 * real, exactly like the platform resolver's own freeaddrinfo(). */
static void tracked_freeaddrinfo(addrinfo_stub *p)
{
    free(p);
}

/* --- BEFORE (vulnerable) snippet begins: tcp.c --- */
static int
get_next_addrinfo(addrinfo_stub *input, addrinfo_stub **result, int wanted_family)
{
    addrinfo_stub *addr = input;
    if (!addr)
        goto fail;

    while (addr && addr->ai_family != wanted_family)
        addr = addr->ai_next;

    if (!addr)
        goto fail; /* no entry of the requested family */

    *result = addr;
    return 0;

fail:
    /* CWE-415: frees the caller's list through a local, by-value
     * copy of the same pointer -- the caller's own variable is left
     * dangling, non-NULL. */
    tracked_freeaddrinfo(input);
    *result = NULL;
    return -1;
}

static int
freerdp_host_connect(int wanted_family)
{
    addrinfo_stub *addr = NULL;
    addrinfo_stub *result = make_addrinfo(); /* resolved list, family AF_INET(2) */

    const int rc = get_next_addrinfo(result, &addr, wanted_family);
    if (rc < 0)
        goto fail; /* get_next_addrinfo() already freed `result` above */

    return 0;

fail:
    /* CWE-415: `result` still holds the same, already-freed pointer
     * get_next_addrinfo() freed on its own fail path above. */
    tracked_freeaddrinfo(result);
    return -1;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* Ask for AF_INET6 (family 23) against a resolved list that only
     * contains an AF_INET (2) entry -- get_next_addrinfo() takes its
     * "no matching entry" fail path, and freerdp_host_connect()'s own
     * fail path then double-frees the same list. */
    int rc = freerdp_host_connect(23 /* AF_INET6-like */);
    printf("freerdp_host_connect rc=%d\n", rc);
    return 0;
}
