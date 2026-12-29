/*
 * Repo: FreeRDP/FreeRDP
 * Commit: 9fc23ad2c2bcc361951556c49b5b018473bf9f3b
 *   ("Fix: memory leak in gdi_create_bitmap() in
 *   libfreerdp/gdi/graphics.c")
 * CVE: none
 * Original file: libfreerdp/gdi/graphics.c
 * Original function: gdi_create_bitmap()
 *
 * Bug: gdi_create_bitmap() allocates a destination pixel buffer,
 * `pDstData`, then hands it to `gdi_CreateBitmap()` to wrap in a GDI
 * bitmap object:
 *
 *     pDstData = winpr_aligned_malloc(1ull * nHeight * nDstStep, 16);
 *     if (!pDstData)
 *         return nullptr;
 *     ...
 *     if (!freerdp_image_copy_no_overlap(...)) {
 *         winpr_aligned_free(pDstData);
 *         return nullptr;
 *     }
 *     bitmap = gdi_CreateBitmap(nWidth, nHeight, gdi->dstFormat, pDstData);
 *     return bitmap;
 *
 * Every OTHER failure path in this function correctly frees
 * `pDstData` before returning -- except the very last one.
 * `gdi_CreateBitmap()` can itself fail (e.g. on allocation failure
 * for the `GDI_BITMAP`/`HGDI_BITMAP` wrapper it constructs) and
 * return NULL, in which case it does NOT take ownership of
 * `pDstData` -- but the BEFORE code returns `gdi_CreateBitmap()`'s
 * result directly with no NULL check at all, silently leaking the
 * just-allocated `pDstData` buffer on that one failure path. Fixed by
 * checking `if (!bitmap) winpr_aligned_free(pDstData);` before
 * returning.
 */
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct { int dummy; } gdi_bitmap_t;

static void *winpr_aligned_malloc(size_t size)
{
    return malloc(size);
}

static void winpr_aligned_free(void *p)
{
    free(p);
}

/* Simulates gdi_CreateBitmap(): wraps pDstData in a bitmap object, but
 * does NOT take ownership of pDstData on failure (mirrors the real
 * function, which can fail its own internal allocation without ever
 * touching the caller-supplied pixel buffer). */
static gdi_bitmap_t *gdi_CreateBitmap(uint32_t width, uint32_t height, uint8_t *pDstData,
                                       int simulate_wrapper_alloc_failure)
{
    (void)width;
    (void)height;
    (void)pDstData;
    if (simulate_wrapper_alloc_failure)
        return NULL; /* pDstData is left entirely untouched */
    return malloc(sizeof(gdi_bitmap_t));
}

/* --- BEFORE (vulnerable) snippet begins: graphics.c:gdi_create_bitmap() --- */
static gdi_bitmap_t *
gdi_create_bitmap(uint32_t nWidth, uint32_t nHeight, int simulate_wrapper_alloc_failure)
{
    uint32_t nDstStep = nWidth * 4;
    uint8_t *pDstData = winpr_aligned_malloc(1ull * nHeight * nDstStep);
    gdi_bitmap_t *bitmap;

    if (!pDstData)
        return NULL;

    /* (freerdp_image_copy_no_overlap()-equivalent step elided --
     * assume it succeeds for this fragment) */

    bitmap = gdi_CreateBitmap(nWidth, nHeight, pDstData, simulate_wrapper_alloc_failure);
    /* CWE-401: no check that bitmap == NULL before returning --
     * gdi_CreateBitmap() failing here leaks pDstData, unlike every
     * earlier failure path in this same function. */
    return bitmap;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    /* gdi_CreateBitmap()'s own internal wrapper allocation fails --
     * pDstData was already successfully allocated and filled, but is
     * never freed on this path. */
    gdi_bitmap_t *bmp = gdi_create_bitmap(64, 64, /*simulate_wrapper_alloc_failure=*/1);
    free(bmp);
    return 0;
}
