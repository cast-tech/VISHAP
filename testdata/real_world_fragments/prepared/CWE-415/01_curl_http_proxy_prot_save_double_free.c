/*
 * Repo: curl/curl
 * Commit: 55e1875729f9d9fc7315cec611bffbd2c817ad89
 * CVE: CVE-2022-42915
 * Original file: lib/http_proxy.c (Curl_connect_done()), lib/url.c
 * (conn_shutdown())
 *
 * Bug: curl 7.77.0 through 7.85.0. When a transfer through an HTTP proxy
 * tunnel (CONNECT) is set up, the easy handle's protocol-specific
 * pointer (data->req.p.http) is temporarily swapped out and the
 * original value saved in conn->connect_state->prot_save so it can be
 * restored later. If the proxy refuses the CONNECT and curl retries with
 * a fresh connection, conn_shutdown() runs a cleanup that frees
 * conn->connect_state->prot_save directly via Curl_safefree() -- WITHOUT
 * clearing data->req.p.http, which may still alias that same freed
 * pointer (it was restored there by an earlier, unrelated call to
 * Curl_connect_done()). The normal end-of-request cleanup later frees
 * data->req.p.http again, freeing the same allocation a second time.
 */
#include <stdlib.h>

struct http_req_state { int dummy; };

struct connect_state {
    struct http_req_state *prot_save; /* saved copy of data->req.p.http during CONNECT */
};

struct connectdata {
    struct connect_state *connect_state;
};

struct Curl_easy {
    struct { struct http_req_state *http; } req; /* req.p.http in real curl */
};

/* real code: lib/http_proxy.c, Curl_connect_done() -- restores the saved
   protocol pointer once the CONNECT tunnel handling is finished */
static void Curl_connect_done(struct Curl_easy *data, struct connect_state *s)
{
    /* restore the protocol pointer */
    data->req.p.http = s->prot_save;   /* data->req.p.http now aliases s->prot_save */
}

static void Curl_safefree_stub(struct http_req_state **p)
{
    free(*p);
    *p = NULL; /* Curl_safefree() clears the pointer it was GIVEN... */
    /* ...but it does NOT know about (and cannot clear) any other alias
       to the same allocation, such as data->req.p.http above */
}

/* real code: lib/url.c, conn_shutdown() */
static void conn_shutdown(struct Curl_easy *data, struct connectdata *conn)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if(conn->connect_state && conn->connect_state->prot_save) {
        /* If this was closed with a CONNECT in progress, cleanup this temporary
           struct arrangement */
        data->req.p.http = NULL;
        Curl_safefree_stub(&conn->connect_state->prot_save);
        /* BUG: this frees the struct that data->req.p.http was restored
           to point at by an earlier Curl_connect_done() call on a
           different connection attempt; only the local alias
           (connect_state->prot_save) is cleared, not the other alias */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

/* normal per-request cleanup, run once the transfer is entirely done */
static void free_request_state(struct Curl_easy *data)
{
    /* DOUBLE FREE: if data->req.p.http still aliases the struct that
       conn_shutdown() already freed via prot_save, this frees it again */
    free(data->req.p.http);
}

void simulate_proxy_connect_retry_double_free(void)
{
    struct Curl_easy data;
    struct connect_state cs;
    struct connectdata conn;

    data.req.p.http = malloc(sizeof(struct http_req_state));
    cs.prot_save = data.req.p.http;   /* saved before the CONNECT attempt */
    conn.connect_state = &cs;

    Curl_connect_done(&data, &cs);    /* restores data->req.p.http = cs.prot_save */
    conn_shutdown(&data, &conn);      /* frees cs.prot_save, leaves data->req.p.http dangling */
    free_request_state(&data);        /* double free */
}
