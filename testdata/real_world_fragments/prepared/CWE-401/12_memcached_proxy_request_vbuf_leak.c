/*
 * Repo: memcached
 * Commit: 46ba41720e640fd40e5949b32499ea022ecd0611
 * CVE: none
 * Original file: proxy_request.c
 * Original function: mcp_request_render()
 *
 * Bug: `vbuf` is a heap buffer allocated to hold a freshly re-rendered
 * request value before process_request() re-parses the new request text.
 * On a parse failure (`ret != 0`) the function returned immediately,
 * before the `pr->vbuf = vbuf;` assignment that lets `vbuf` be tracked
 * (and eventually freed) via `pr`. Since `vbuf` was neither stored
 * anywhere nor freed on that path, it leaked.
 */
#include <stdlib.h>

typedef struct {
    char *vbuf;
    int vlen;
} mcp_parser_t;

typedef struct {
    const char *request;
    mcp_parser_t parser[8];
} mcp_request_t;

static int process_request(mcp_parser_t *pr, const char *request, long len)
{ (void)pr; (void)request; (void)len; return -1; /* simulate parse failure */ }

int mcp_request_render(mcp_request_t *rq, int idx, const char *temp, const char *p,
                        char *vbuf, int vlen)
{
    mcp_parser_t *pr = &rq->parser[idx];

    /* --- BEFORE (vulnerable) snippet begins --- */
    int ret = process_request(pr, rq->request, p - temp);
    if (ret != 0) {
        return ret;              /* leaks vbuf on this path */
    }
    pr->vbuf = vbuf;
    pr->vlen = vlen;
    return 0;
    /* --- BEFORE (vulnerable) snippet ends --- */
}
