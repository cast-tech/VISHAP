/*
 * Repo: curl
 * Commit: deca8039991886a559b67bcd6701db800a5cf764
 * CVE: CVE-2024-2398
 * Original file: lib/http2.c
 * Original function: on_header() (nghttp2 header callback; PUSH_PROMISE
 * header accumulation path)
 *
 * Bug: while accumulating headers for an incoming HTTP/2 PUSH_PROMISE,
 * each header line is malloc'd and appended to stream->push_headers[].
 * When the number of accumulated headers exceeds an internal safety limit
 * (1000), the code bails out by freeing only the `push_headers` array
 * itself (`Curl_safefree(stream->push_headers)`, modeled here as a plain
 * free()) without first freeing the `push_headers_used` individually
 * malloc'd header strings it points to. A malicious HTTP/2 server can
 * repeat PUSH_PROMISE frames with excessive headers to leak multiple
 * megabytes of memory per response.
 */
#include <stdlib.h>

struct h2_stream_ctx {
    char **push_headers;       /* array of malloc'd header strings */
    size_t push_headers_used;  /* number of strings currently stored */
    size_t push_headers_alloc; /* allocated capacity of the array */
};

static void failf_stub(const char *fmt) { (void)fmt; }

#define NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE (-531)

static int on_header_push_promise(struct h2_stream_ctx *stream, char *hdr)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if(stream->push_headers_used >= stream->push_headers_alloc) {
        char **headp;
        if(stream->push_headers_alloc > 1000) {
            /* this is beyond crazy many headers, bail out */
            failf_stub("Too many PUSH_PROMISE headers");
            free(stream->push_headers);   /* leaks the push_headers_used
                                              strings already stored in it */
            stream->push_headers = NULL;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        stream->push_headers_alloc *= 2;
        headp = realloc(stream->push_headers,
                         stream->push_headers_alloc * sizeof(char *));
        if(!headp) {
            free(stream->push_headers);
            stream->push_headers = NULL;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        stream->push_headers = headp;
    }
    stream->push_headers[stream->push_headers_used++] = hdr;
    return 0;
    /* --- BEFORE (vulnerable) snippet ends --- */
}
