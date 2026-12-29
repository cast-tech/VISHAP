/*
 * Repo: FFmpeg
 * Commit: 65fc0db581c4ee2a891b7b72f6056357ceb3b0bd
 * CVE: none
 * Original file: libavformat/hlsenc.c (function parse_playlist)
 *
 * BEFORE (vulnerable) snippet: vs->vtt_basename (derived from a filename/
 * URL) is passed directly as the format string to snprintf(), with
 * vtt_index as its sole vararg. A '%' in the basename is interpreted as a
 * conversion specifier.
 */

typedef struct HLSVTTStream {
    int has_subtitle;
    char *vtt_basename;
    void *vtt_avf;
} HLSVTTStream;

int extract_segment_number(const char *line);
const char *av_basename(const char *path);
void *av_mallocz(unsigned long size);
void ff_format_set_url(void *avf, char *url);

#define AVERROR(x) (-(x))
#define ENOMEM 12

void parse_playlist_fragment(HLSVTTStream *vs, const char *line)
{
    int ret;

    if (vs->has_subtitle) {
        int vtt_index = extract_segment_number(line);
        const char *vtt_basename = av_basename(vs->vtt_basename);
        int len = strlen(vtt_basename) + 11;
        char *vtt_file = av_mallocz(len);
        if (!vtt_file) {
            ret = AVERROR(ENOMEM);
            goto fail;
        }
        snprintf(vtt_file, len, vtt_basename, vtt_index);
        ff_format_set_url(vs->vtt_avf, vtt_file);
    }
fail:
    return;
}
