/*
 * Repo: libssh2/libssh2
 * Commit: a13bb6c773f0d55ad1628cede57e99803cd898d9
 *   ("publickey: fix potential OOB read in
 *   `libssh2_publickey_list_fetch()`")
 * CVE: CVE-2026-66034 (GHSA-w6g9-cpfp-22gc)
 * Original file: src/publickey.c
 * Original function: libssh2_publickey_list_fetch()
 * Bug: the version-1 publickey-list response parser reads a
 *   server-controlled 32-bit `comment_len` field (itself bounds-checked
 *   before reading) and then treats the next `comment_len` bytes of the
 *   parse buffer as the comment's value, WITHOUT verifying that many
 *   bytes actually remain in the buffer:
 *
 *       if (comment_len) {
 *           ...
 *           list[keys].attrs[0].value = (char *)pkey->listFetch_s;
 *           list[keys].attrs[0].value_len = comment_len;
 *           pkey->listFetch_s += comment_len;
 *       }
 *
 *   A malicious SSH server can advertise an arbitrary (up to ~4GB)
 *   `comment_len` far larger than the actual response data, so the
 *   stored `(value, value_len)` pair describes a heap region that
 *   extends well past the true end of `listFetch_data`. Any later
 *   consumer that reads `value_len` bytes from `value` (e.g. to copy
 *   or display the comment) performs a heap out-of-bounds read, leaking
 *   adjacent heap memory (useful for defeating ASLR) and, per the
 *   advisory, corrupting allocator state on top. Fixed by adding a
 *   `pkey->listFetch_s + comment_len > pkey->listFetch_data +
 *   pkey->listFetch_data_len` bounds check before trusting
 *   `comment_len` at all.
 * Fragment note: `LIBSSH2_PUBLICKEY`/attribute structs reduced to the
 *   fields that matter; the immediate consumer of `value`/`value_len`
 *   is modeled as a simple copy, matching how a caller of
 *   libssh2_publickey_list_fetch() would read the returned attribute.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *value;
    uint32_t value_len;
} publickey_attr;

typedef struct {
    const unsigned char *listFetch_data;     /* start of the response buffer */
    uint32_t listFetch_data_len;             /* true length of that buffer */
    const unsigned char *listFetch_s;        /* current parse cursor */
} pubkey_fetch_state;

static uint32_t ntohu32(const unsigned char *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

/*
 * Models the version-1 comment-field handling inside
 * libssh2_publickey_list_fetch()'s response parser.
 */
static void parse_comment_field(pubkey_fetch_state *pkey, publickey_attr *attr)
{
    uint32_t comment_len = ntohu32(pkey->listFetch_s); /* server-controlled */
    pkey->listFetch_s += 4;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (comment_len) {
        attr->value = (const char *) pkey->listFetch_s;
        attr->value_len = comment_len; /* no check that comment_len bytes
                                           actually remain in the buffer */
        pkey->listFetch_s += comment_len;
    } else {
        attr->value = NULL;
        attr->value_len = 0;
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* Server response buffer: only 8 bytes of real data after the
       length field, but the server claims a much larger comment_len. */
    unsigned char data[12] = { 0x00, 0x00, 0x27, 0x10, /* comment_len = 10000 */
                                'A', 'B', 'C', 'D',
                                'E', 'F', 'G', 'H' };

    pubkey_fetch_state pkey = { data, sizeof(data), data };
    publickey_attr attr = { 0 };

    parse_comment_field(&pkey, &attr);

    /* Any caller reading `attr.value_len` bytes from `attr.value` (as
       real libssh2 client code does when surfacing the comment
       attribute) reads far past the 12-byte `data` buffer. */
    char out[64];
    memcpy(out, attr.value, attr.value_len > sizeof(out) ? sizeof(out)
                                                           : attr.value_len);
    printf("read %u bytes (heap OOB read for the real, larger value_len)\n",
           attr.value_len);
    return 0;
}
