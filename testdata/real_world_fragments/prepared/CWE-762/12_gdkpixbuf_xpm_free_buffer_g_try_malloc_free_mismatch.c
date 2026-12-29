/*
 * Repo: GNOME/gdk-pixbuf
 * Commit: bea6cb486735670d0d06dd88f5c7ffdfdacb86f1 ("Use g_free, since
 * the buffer is allocated with g_try_alloc().")
 * CVE: none
 * Original file: gdk-pixbuf/io-xpm.c
 * Original function: free_buffer() (registered as the
 * GdkPixbufDestroyNotify for pixbufs built by pixbuf_create_from_xpm())
 *
 * Bug: the XPM loader allocates the decoded RGB(A) pixel buffer with
 * GLib's tracked allocator:
 *
 *     pixels = g_try_malloc (w * h * 4);   -- or w*h*3
 *     ...
 *     return gdk_pixbuf_new_from_data (pixels, GDK_COLORSPACE_RGB, ...,
 *                                       free_buffer, NULL);
 *
 * `free_buffer()` is stored as the pixbuf's destroy-notify callback,
 * invoked later (whenever the resulting GdkPixbuf is finalized) to
 * release `pixels`. The original implementation released it with the
 * plain C library allocator instead of GLib's matching one:
 *
 *     static void free_buffer (guchar *pixels, gpointer data) {
 *         free (pixels);
 *     }
 *
 * `pixels` was obtained from `g_try_malloc()`, not `malloc()`.
 * GLib's allocator is not guaranteed to be the platform's plain
 * malloc()/free() -- it can be redirected to a different backend
 * entirely via `g_mem_set_vtable()` (used historically for custom
 * debugging/profiling allocators and on some platforms for a
 * different heap), and even where it happens to wrap malloc()
 * directly, mixing the two allocator APIs is undefined per both
 * libraries' documented contracts: a mismatched
 * allocation/deallocation function pairing (CWE-762). The fix is a
 * one-word change to `g_free (pixels);`.
 *
 * Fragment note: `g_try_malloc()`/`g_free()` are modeled as a minimal
 * tracked allocator (mirroring how GLib's real allocator can be
 * redirected via `g_mem_set_vtable()` to a backend other than plain
 * malloc/free), so that releasing one of its blocks via a raw,
 * pool-unaware `free()` is visibly wrong: `free()` never clears the
 * allocator's own live-block bookkeeping for that pointer, exactly
 * mirroring the real bug's effect of leaving GLib's allocator
 * inconsistent about a block it still believes it owns.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *gpointer;
typedef unsigned char guchar;

#define TRACK_CAP 8

/* Minimal stand-in for GLib's allocator: tracks every live block it
 * handed out, exactly as a custom g_mem_set_vtable() backend (or
 * GLib's own slice allocator, historically) would. */
typedef struct {
    void *live[TRACK_CAP];
    int count;
} glib_alloc_tracker_t;

static glib_alloc_tracker_t glib_heap = { .count = 0 };

static gpointer g_try_malloc(size_t size)
{
    void *p = malloc(size);
    if (p && glib_heap.count < TRACK_CAP)
        glib_heap.live[glib_heap.count++] = p;
    return p;
}

/* Correct release: must go through GLib's own allocator so its
 * bookkeeping stays consistent. */
static void g_free(gpointer p)
{
    for (int i = 0; i < glib_heap.count; i++) {
        if (glib_heap.live[i] == p) {
            glib_heap.live[i] = glib_heap.live[--glib_heap.count];
            break;
        }
    }
    free(p);
}

/* --- BEFORE (vulnerable) snippet begins: gdk-pixbuf/io-xpm.c --- */
static void
free_buffer(guchar *pixels, gpointer data)
{
    /* CWE-762: `pixels` was obtained from g_try_malloc(), not the
     * plain C library allocator -- this releases it with the wrong
     * deallocation function, bypassing GLib's own allocator
     * bookkeeping for the block. */
    free(pixels);
}
/* --- BEFORE (vulnerable) snippet ends --- */

static guchar *
pixbuf_create_from_xpm(int w, int h)
{
    guchar *pixels = g_try_malloc((size_t) w * h * 4);
    if (pixels)
        memset(pixels, 0, (size_t) w * h * 4);
    return pixels;
}

int main(void)
{
    guchar *pixels = pixbuf_create_from_xpm(4, 4);

    printf("glib_heap tracks %d live block(s) after allocation\n",
           glib_heap.count);

    /* Simulates the GdkPixbuf destroy-notify callback firing when the
     * pixbuf built from `pixels` is finalized. */
    free_buffer(pixels, NULL);

    printf("glib_heap still tracks %d live block(s) after free_buffer() "
           "used free() instead of g_free()\n", glib_heap.count);

    return 0;
}
