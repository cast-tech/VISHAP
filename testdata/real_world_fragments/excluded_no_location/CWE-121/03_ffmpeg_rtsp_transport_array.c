/*
 * Repo: FFmpeg
 * Commit: 94a3d2e49caa23f9a9506b226ada1344a91ce24d
 * CVE: none
 * Original file: libavformat/rtsp.c
 *
 * BEFORE (vulnerable): rtsp_parse_transport() parses a comma-separated
 * list of `Transport:` header entries from an untrusted RTSP server
 * response. Each loop iteration takes `th = &reply->transports[reply->
 * nb_transports]` (real file, libavformat/rtsp.c:864, just before the
 * parsing shown here) and then increments `nb_transports` with no upper
 * bound check against RTSP_MAX_TRANSPORTS (8) - a server sending more
 * than 8 transport specs walks `th` (and therefore the write range
 * behind it) past the end of the stack/embedded `transports[8]` array.
 * Reconstructed here with the real RTSP_MAX_TRANSPORTS constant and a
 * minimal RTSPTransportField/RTSPMessageHeader (only the array + counter
 * field kept; ~15 unrelated fields on each real struct in
 * libavformat/rtsp.h omitted) plus the `th = &reply->transports[...]`
 * line that the markdown's own BEFORE snippet elided with "...".
 */

#define RTSP_MAX_TRANSPORTS 8

typedef struct RTSPTransportField {
    int port_min;
} RTSPTransportField;

typedef struct RTSPMessageHeader {
    RTSPTransportField transports[RTSP_MAX_TRANSPORTS];
    int nb_transports;
} RTSPMessageHeader;

static void rtsp_parse_transport(RTSPMessageHeader *reply, const char *p)
{
    RTSPTransportField *th;

    reply->nb_transports = 0;

    while (*p != '\0') {
        th = &reply->transports[reply->nb_transports];
        (void)th;

        while (*p != ';' && *p != '\0' && *p != ',')
            p++;
        if (*p == ',')
            p++;

        reply->nb_transports++;
    }
}
