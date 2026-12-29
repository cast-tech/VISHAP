/*
 * Repo: libexpat/libexpat
 * Commit: eb0362808b4f9f1e2345a0cf203b8cc196d776d9 ("Prevent integer
 *   overflow in storeRawNames")
 * CVE: none formally assigned in the commit itself (documented with a
 *   full proof-of-concept in the commit message)
 * Original file: expat/lib/xmlparse.c
 * Original function: storeRawNames()
 * Bug: while caching a tag's raw (pre-normalization) name bytes for
 *   later use (e.g. namespace-prefix reporting), storeRawNames()
 *   computed the buffer size needed to hold both the processed name
 *   and the raw name as:
 *
 *       bufSize = nameLen + ROUND_UP(tag->rawNameLength, sizeof(XML_Char));
 *
 *   with `bufSize`, `nameLen`, and `tag->rawNameLength` all `int`. By
 *   carefully sizing an XML document (via `m_buffer` growth behavior
 *   and UTF-16 encoding, where every ASCII tag-name byte becomes two
 *   bytes on the wire but one byte once converted), an attacker can
 *   drive `nameLen + rawNameLength` to overflow `INT_MAX`. The
 *   resulting wrapped (small or negative-as-huge-when-compared)
 *   `bufSize` either skips the subsequent `REALLOC()` entirely (because
 *   the wrapped value compares as "already big enough") or reallocates
 *   a buffer far smaller than actually needed, while the code still
 *   goes on to copy `tag->rawNameLength` bytes of raw name data into
 *   the buffer -- a heap-based buffer overflow triggered purely by
 *   document size/shape, no malformed XML syntax required. Fixed by
 *   computing the raw-name length as `size_t` and explicitly checking
 *   `rawNameLen > (size_t)INT_MAX - nameLen` before adding, bailing out
 *   with `XML_FALSE` on overflow.
 * Fragment note: `tag`/buffer-growth machinery reduced to the fields
 *   that matter; the raw-name copy that follows the size computation is
 *   modeled explicitly so the undersized-allocation consequence is
 *   concrete.
 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *buf;
    char *bufEnd;
    int rawNameLength; /* attacker-influenced via document size/encoding */
} parser_tag;

#define ROUND_UP(n, sz) ((((n) + (sz) - 1) / (sz)) * (sz))

/*
 * Models storeRawNames()'s buffer-sizing step and the raw-name copy
 * that follows it.
 */
static void store_raw_name(parser_tag *tag, int nameLen,
                            const char *raw_name_data)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    int bufSize = nameLen + ROUND_UP(tag->rawNameLength, (int) sizeof(char));
    /* both operands and the sum are plain `int`: can overflow INT_MAX
       for a large enough rawNameLength */

    if (bufSize > tag->bufEnd - tag->buf) {
        char *temp = realloc(tag->buf, (size_t) bufSize); /* wrapped
                                                               bufSize
                                                               can make
                                                               this
                                                               allocate
                                                               far too
                                                               little,
                                                               or skip
                                                               entirely
                                                               if the
                                                               wrapped
                                                               value
                                                               looks
                                                               "big
                                                               enough" */
        if (temp == NULL)
            return;
        tag->buf = temp;
        tag->bufEnd = temp + bufSize;
    }

    char *rawNameBuf = tag->buf + nameLen;
    memcpy(rawNameBuf, raw_name_data,
           (size_t) tag->rawNameLength); /* heap buffer overflow when
                                             bufSize wrapped too small */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int main(void)
{
    parser_tag tag;
    tag.buf = malloc(64);
    tag.bufEnd = tag.buf + 64;

    /* Representative attacker-controlled huge rawNameLength (the real
       PoC drives nameLen + rawNameLength just past INT_MAX using a
       carefully sized UTF-16 document; INT_MAX is used directly here
       to keep the fragment self-contained and demonstrate the same
       wraparound arithmetic). */
    tag.rawNameLength = INT_MAX - 8;

    char raw_name_data[16] = "AAAAAAAAAAAAAAA";
    store_raw_name(&tag, /*nameLen=*/16, raw_name_data);

    printf("done\n");
    return 0;
}
