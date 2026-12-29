/*
 * Repo: vim
 * Commit: b29f4abcd4b3 (patch 9.1.0648)
 * CVE: CVE-2024-41965
 * Original file: src/ex_cmds2.c
 * Original function: dialog_changed()
 *
 * Bug: a buffer keeps three name pointers (b_ffname, b_sfname, b_fname) that may
 * alias one heap block. When a write fails for an unnamed buffer, dialog_changed()
 * cleared all three with VIM_CLEAR(), which frees each non-NULL pointer. VIM_CLEAR
 * only NULLs the pointer it is given, so the aliases still hold the freed block and
 * it is freed a second (and third) time.
 *
 * Minimal standalone extraction; the aliasing is set up the way vim's buffer-name
 * code does it (short name == full name, display name == short name).
 */
#include <stdlib.h>
#include <string.h>

#define VIM_CLEAR(p) do { if ((p) != NULL) { free(p); (p) = NULL; } } while (0)

typedef struct file_buffer {
    char *b_ffname; /* full path */
    char *b_sfname; /* short name, may be the same pointer as b_ffname */
    char *b_fname;  /* name shown to the user: b_sfname or b_ffname */
} buf_T;

static void unchanged(buf_T *buf) { (void)buf; }

static buf_T *buf_new(const char *name)
{
    buf_T *buf = (buf_T *)calloc(1, sizeof(buf_T));
    if (buf == NULL)
        return NULL;
    buf->b_ffname = strdup(name);
    buf->b_sfname = buf->b_ffname; /* short name not shortened: same block */
    buf->b_fname = buf->b_sfname;
    return buf;
}

static void dialog_changed_old(buf_T *buf, int empty_bufname)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    /* restore to empty when write failed */
    if (empty_bufname)
    {
        VIM_CLEAR(buf->b_fname);
        VIM_CLEAR(buf->b_ffname); /* same block as b_fname: double free */
        VIM_CLEAR(buf->b_sfname); /* and again */
        unchanged(buf);
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
    buf_T *buf = buf_new("Xnoname");
    if (buf == NULL)
        return 1;
    dialog_changed_old(buf, 1);
    free(buf);
    return 0;
}
