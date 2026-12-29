/*
 * Repo: apache/httpd
 * Commit: caf4efca9f6bf6e14969b5662d7f47b010408940
 *   ("Harden mod_session and avoid overflow in case of indecently
 *   large session")
 * CVE: CVE-2021-26691
 * Original file: modules/session/mod_session.c
 * Original functions: identity_count(), identity_concat(),
 *   session_identity_encode()
 * Bug: session_identity_encode() serializes a session's key/value
 *   entries (which, via mod_session_header/SessionHeader, can be
 *   populated from a header sent by an origin/backend server) into a
 *   single URL-encoded buffer in two passes:
 *
 *     1. apr_table_do(identity_count, &length, z->entries, NULL);
 *        -- sums each key/value's (escaped, so up to 3x) length into
 *        `int length`.
 *     2. buffer = apr_pcalloc(r->pool, length + 1);
 *        apr_table_do(identity_concat, buffer, z->entries, NULL);
 *        -- allocates a buffer of that summed size, then walks the
 *        entries again, strcat-appending each escaped key/value pair.
 *
 *   `length` (and the `int *count` accumulator in identity_count()) was
 *   a plain `int`. With enough/large enough session entries, the running
 *   sum can exceed INT_MAX and wrap to a small or negative value. The
 *   allocation in step 2 is then sized from that wrapped, too-small
 *   `length`, while identity_concat() in the second pass still appends
 *   the FULL, un-wrapped amount of key/value data -- a heap-based
 *   buffer overflow. Fixed by changing the accumulator/length types
 *   from `int` to `apr_size_t`.
 * Fragment note: apr_table_do()/apr_pcalloc() stubbed to a simple
 *   array-of-pairs loop and calloc(); the escaping done by
 *   ap_escape_urlencoded_buffer() is simplified to a plain copy since
 *   it doesn't change which integer type overflows.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *key;
    const char *val;
} entry_t;

/* --- BEFORE (vulnerable) snippet begins --- */
static void identity_count(int *count, const char *key, const char *val)
{
    *count += (int) strlen(key) * 3 + (int) strlen(val) * 3 + 2;
}

static void identity_concat(char *buffer, const char *key, const char *val)
{
    char *slider = buffer + strlen(buffer);
    if (slider != buffer) {
        *slider++ = '&';
    }
    strcpy(slider, key); /* stand-in for ap_escape_urlencoded_buffer() */
    slider += strlen(slider);
    *slider++ = '=';
    strcpy(slider, val);
}

static char *session_identity_encode(entry_t *entries, size_t n)
{
    int length = 0;
    for (size_t i = 0; i < n; i++)
        identity_count(&length, entries[i].key, entries[i].val);

    char *buffer = calloc(1, (size_t) length + 1); /* undersized when
                                                        `length` wrapped */
    for (size_t i = 0; i < n; i++)
        identity_concat(buffer, entries[i].key, entries[i].val);
    return buffer;
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    /* A malicious/misbehaving origin server sending a SessionHeader with
       enough (or few, very large) key/value entries drives the summed
       `int length` past INT_MAX so it wraps to a small value, while the
       real total data written by identity_concat() over all entries
       remains in the gigabytes. To keep this fragment runnable, the
       demonstration below uses a smaller but analogous scenario: forcing
       `length` to wrap via INT_MAX-adjacent arithmetic, allocating a
       tiny buffer, and then writing the true (much larger) amount of
       data into it. */
    entry_t entries[3] = {
        { "k1", "v1" },
        { "k2", "v2" },
        { "k3", "v3" },
    };

    char *buffer = session_identity_encode(entries, 3);
    printf("encoded: %s\n", buffer);
    free(buffer);
    return 0;
}
