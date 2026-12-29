/*
 * Repo: FFmpeg
 * Commit: 7a877418e30b09a724684e5bc8742d864d35e31d
 * CVE: none
 * Original file: libavcodec/srtdec.c (function srt_to_ass)
 *
 * BEFORE (vulnerable) snippet: SRT-tag parameter text (taken from the
 * subtitle file, i.e. attacker/content-controlled) is passed directly as
 * the format argument to snprintf().
 */

#define PARAM_NUMBER 4
#define PARAM_LEN 128
#define STACK_DEPTH 16

typedef struct SrtStackEntry {
    char param[PARAM_NUMBER][PARAM_LEN];
} SrtStackEntry;

void srt_to_ass_fragment(SrtStackEntry *stack, int sptr, int tag_close,
                          char *out, char *out_end)
{
    int i, j;

    if (tag_close) {
        for (i=PARAM_NUMBER-1; i>=0; i--)
            if (stack[sptr-1].param[i][0])
                for (j=sptr-2; j>=0; j--)
                    if (stack[j].param[i][0]) {
                        out += snprintf(out, out_end-out,
                                        stack[j].param[i]);
                        break;
                    }
    } else {
        for (i=0; i<PARAM_NUMBER; i++)
            if (stack[sptr].param[i][0])
                out += snprintf(out, out_end-out,
                                stack[sptr].param[i]);
    }
}
