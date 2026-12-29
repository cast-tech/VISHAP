/*
 * Repo: FFmpeg/FFmpeg
 * Commit: c94f9e854228e0ea00e1de8769d8d3f7cab84a55
 * CVE: CVE-2013-4265
 * NVD CWE: CWE-476
 * Original file: mem.c
 * Original function: av_reallocp_array
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): The av_reallocp_array function in libavutil/mem.c in FFmpeg before 2.0.1 has an unspecified impact and remote vectors related to a "wrong return code" and a resultant NULL pointer dereference.
 * Fix (changed lines, for reference):
 *   -     if (!*ptrptr && !(nmemb && size))
 *   +     if (!*ptrptr && nmemb && size)
 */
int av_reallocp_array(void *ptr, size_t nmemb, size_t size)
 {
     void **ptrptr = ptr;
     *ptrptr = av_realloc_f(*ptrptr, nmemb, size);
    if (!*ptrptr && !(nmemb && size))
         return AVERROR(ENOMEM);
     return 0;
 }
