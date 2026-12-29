/*
 * Repo: nginx
 * Commit: official patch http://nginx.org/download/patch.2013.chunked.txt
 *         (fixed in 1.5.0 / 1.4.1)
 * CVE: CVE-2013-2028
 * Original files: src/http/ngx_http_parse.c (ngx_http_parse_chunked),
 *                 src/http/ngx_http_request_body.c
 *                 (ngx_http_discard_request_body_filter,
 *                  ngx_http_read_discarded_request_body)
 *
 * Bug: ngx_http_parse_chunked() parses a chunked-transfer-encoding request
 * body and stores the remaining bytes expected for the current chunk in
 * `ctx->size` (a signed off_t). A specially crafted chunk-size line (a very
 * large hex chunk size, or one combined with particular whitespace/parse
 * edge cases) could drive `ctx->size` negative before the parser's own
 * "invalid" checks caught it. The discard-body filter propagates this
 * negative value into `r->headers_in.content_length_n`, which
 * ngx_http_read_discarded_request_body() then clamps with
 * `size = (size_t) ngx_min(content_length_n, NGX_HTTP_DISCARD_BUFFER_SIZE)`.
 * Because content_length_n is negative and ngx_min just picks the smaller
 * signed value, the negative number wins the min -- and casting a negative
 * off_t to the unsigned `size_t size` turns it into a huge unsigned value.
 * `recv(c, buffer, size)` is then called with that huge `size` against a
 * fixed 4096-byte STACK buffer (`u_char buffer[NGX_HTTP_DISCARD_BUFFER_SIZE]`),
 * so recv() can write attacker-supplied bytes for as long as the network
 * keeps sending, smashing the stack far past the 4096-byte buffer.
 */
#include <cstddef>
#include <cstdint>
#include <algorithm>

typedef long off_t_like;
#define NGX_HTTP_DISCARD_BUFFER_SIZE 4096

/* Stand-ins for nginx's request/body-parse state; only the fields the bug
 * actually touches are kept. */
struct ngx_http_chunked_t {
    off_t_like size;   /* can be driven negative by a malformed chunk-size line */
};

struct ngx_http_headers_in_t {
    off_t_like content_length_n;
};

struct ngx_http_request_t {
    ngx_http_headers_in_t headers_in;
};

/* Simulates the real recv(): it writes up to `size` attacker-controlled
 * bytes into `buffer`, limited only by how much data the peer sends -- it
 * does NOT know or care that `buffer` is only 4096 bytes. */
static long fake_recv(unsigned char *buffer, size_t size);

/* Reconstructed near-verbatim from ngx_http_request_body.c (pre-fix). */
static int ngx_http_read_discarded_request_body(ngx_http_request_t *r)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    size_t size;
    long n;
    unsigned char buffer[NGX_HTTP_DISCARD_BUFFER_SIZE]; /* fixed stack buffer */

    for (;;) {
        if (r->headers_in.content_length_n == 0) {
            return 0; /* NGX_OK */
        }

        /* BUG: content_length_n can be negative here (propagated from a
           chunked-parser off_t that went negative); ngx_min() picks the
           (negative) smaller value, and casting it to size_t below turns
           it into a huge unsigned length. */
        size = (size_t) std::min<off_t_like>(r->headers_in.content_length_n,
                                              NGX_HTTP_DISCARD_BUFFER_SIZE);

        n = fake_recv(buffer, size); /* writes up to `size` bytes into a 4096-byte buffer */

        if (n <= 0) {
            return 0;
        }

        r->headers_in.content_length_n -= n;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

static long fake_recv(unsigned char *buffer, size_t size)
{
    /* Harness stand-in: a real socket recv() would happily write `size`
       bytes (as much as the attacker sends) into `buffer`. */
    for (size_t i = 0; i < size && i < 1u << 20; i++) buffer[i] = 'A';
    return (long)size;
}

int reproduce_bug(void)
{
    ngx_http_request_t r;
    /* Malformed chunked body drove ctx->size, and hence content_length_n,
       negative before nginx's own bounds check rejected it. */
    r.headers_in.content_length_n = -1;
    return ngx_http_read_discarded_request_body(&r);
}
