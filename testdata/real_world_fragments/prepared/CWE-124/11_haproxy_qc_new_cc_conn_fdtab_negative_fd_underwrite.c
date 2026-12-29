/*
 * Repo: haproxy/haproxy
 * Commit: 2dedbe76c9d2980e3892abcf8ab94d5c6a43815d ("BUG/MINOR: quic:
 * fdtab array underflow access")
 * CVE: none (reported as GH #2247, fixed before any CVE was filed)
 * Original file: src/quic_conn.c
 * Original function: qc_new_cc_conn()
 *
 * Bug: when a QUIC connection needs to be turned into a lightweight
 * "closing connection" (`cc_qc`) object, `qc_new_cc_conn()` copies the
 * original connection's file descriptor and immediately re-homes the
 * global `fdtab[]` entry's owner pointer to the new object:
 *
 *     cc_qc->fd = qc->fd;
 *     fdtab[cc_qc->fd].owner = cc_qc;
 *
 * `qc->fd` is legitimately -1 when the QUIC connection is still using
 * the shared listener socket rather than its own dedicated fd (this
 * happens before the connection has been fully established/migrated).
 * `fdtab` is a heap array allocated once at startup
 * (`calloc(global.maxsock, sizeof(*fdtab))` in `init_pollers()`) and
 * indexed directly by fd with no bounds check. `fdtab[-1]` is a
 * negative array index that lands 24 bytes (`sizeof(*fdtab)` in the
 * real struct) BEFORE the start of that heap allocation -- a CWE-124
 * buffer underwrite hit on every QUIC connection closed while still on
 * the listener socket. The fix adds `if (qc->fd >= 0)` before the
 * write.
 *
 * Verification: compiled and run under -fsanitize=address; ASan
 * reports "heap-buffer-overflow ... WRITE of size 8 ... located 24
 * bytes to the left of" the `fdtab` heap region, exactly matching the
 * upstream-reported backtrace's diagnostic, at the
 * `fdtab[cc_qc->fd].owner = cc_qc;` line below.
 */
#include <stdio.h>
#include <stdlib.h>

/* Simplified stand-in for haproxy's `struct fdtab` (include/haproxy/fd-t.h)
 * -- only the field this bug touches is kept. */
struct fdtab {
    void *owner;
    long  state;
    long  thread_mask;
};

static struct fdtab *fdtab;   /* real: global array, sized to maxsock */

/* Minimal stand-ins for the two connection objects involved. */
typedef struct quic_conn {
    int fd;
} quic_conn;

typedef struct quic_cc_conn {
    int fd;
} quic_cc_conn;

static void init_pollers(int maxsock)
{
    /* real: fdtab = calloc(global.maxsock, sizeof(*fdtab)); in src/fd.c */
    fdtab = calloc((size_t) maxsock, sizeof(*fdtab));
}

/* --- BEFORE (vulnerable) snippet begins: src/quic_conn.c, qc_new_cc_conn() --- */
static struct quic_cc_conn *
qc_new_cc_conn(struct quic_conn *qc)
{
    struct quic_cc_conn *cc_qc = malloc(sizeof(*cc_qc));
    if (!cc_qc)
        return NULL;

    cc_qc->fd = qc->fd;
    /* CWE-124: qc->fd is -1 whenever the QUIC connection is still
     * riding on the shared listener socket rather than its own fd;
     * fdtab[-1] underwrites 24 bytes before the heap-allocated
     * fdtab[] array with no bounds check at all. */
    fdtab[cc_qc->fd].owner = cc_qc;

    return cc_qc;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    init_pollers(1024);

    /* A QUIC connection that hasn't been migrated off the shared
     * listener socket yet -- exactly the state the upstream report
     * (GH #2247) hit when closing such a connection. */
    quic_conn qc;
    qc.fd = -1;

    struct quic_cc_conn *cc_qc = qc_new_cc_conn(&qc);

    printf("cc_qc=%p cc_qc->fd=%d\n", (void *) cc_qc, cc_qc->fd);
    free(cc_qc);
    free(fdtab);
    return 0;
}
