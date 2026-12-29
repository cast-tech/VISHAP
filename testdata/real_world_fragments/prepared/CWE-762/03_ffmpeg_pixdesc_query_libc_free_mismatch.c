/*
 * Repo: FFmpeg
 * Commit: 797c232ef84d3886a25270cef8b630caf5a491cc
 * CVE: none (Coverity CID 1415949)
 * Original file: libswscale/tests/pixdesc_query.c
 * Original function: pixdesc_query test loop
 *
 * Bug: pix_fmts is built up via av_dynarray_add(&pix_fmts, &nb_pix_fmts, ...),
 * which internally (re)allocates the array using FFmpeg's own allocator
 * family (av_realloc/av_malloc). The array was released with the plain libc
 * free() instead of av_free() - a cross-allocator-family mismatch.
 */

static void *av_dynarray_add(void *tab_ptr, int *nb_ptr, void *elem);
static void av_free(void *ptr);
static int cmp_str(const void *a, const void *b);

static void pixdesc_query_case(const char **class_name)
{
    const char **pix_fmts = 0;
    int nb_pix_fmts = 0;
    int j;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if (pix_fmts) {
        qsort(pix_fmts, nb_pix_fmts, sizeof(*pix_fmts), cmp_str);

        printf("%s:\n", *class_name);
        for (j = 0; j < nb_pix_fmts; j++)
            printf("  %s\n", pix_fmts[j]);
        printf("\n");

        free(pix_fmts);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}
