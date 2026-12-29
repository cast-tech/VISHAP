/*
 * Repo: FFmpeg
 * Commit: e27d91ca712fdc73b31e83ecdba906a4e576686a
 * CVE: none
 * Original file: libavformat/mccdec.c
 * Original function: mcc_read_header()
 *
 * Bug: For certain alias indices, aliases[idx].value can be NULL (with
 * aliases[idx].len == 0). The code called
 * bytestream2_put_buffer(&pb, aliases[idx].value, aliases[idx].len)
 * unconditionally, passing a NULL pointer into the bytestream writer.
 */

typedef struct PutByteContext PutByteContext;
struct PutByteContext {
    unsigned char *buffer;
};

typedef struct MccAlias MccAlias;
struct MccAlias {
    unsigned char *value;
    int len;
};

static void mcc_process_alias(PutByteContext pb, MccAlias *aliases, int v)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if (v >= 16 && v <= 35) {
        int idx = v - 16;
        bytestream2_put_buffer(&pb, aliases[idx].value, aliases[idx].len);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}
