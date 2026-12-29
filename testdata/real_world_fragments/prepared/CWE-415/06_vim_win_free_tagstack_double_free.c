/*
 * Repo: vim/vim
 * Commit: 8a0bbe7b8aad6f8da28dee218c01bc8a0185a2d5 (patch 9.1.0647)
 * CVE: CVE-2024-41957
 * Original file: src/window.c
 * Original function: win_free()
 *
 * Bug: when a window is closed, win_free() frees each entry of the
 * window's tag stack directly with vim_free() on tagname/user_data,
 * which does not clear the freed pointers. A short time later (still as
 * part of the same window-close sequence), the window's quickfix list
 * is also torn down; if that quickfix list happens to share a pointer
 * with one of the now-freed (but not NULLed) tagstack entries -- which
 * can happen via Vim's internal tagstack/quickfix aliasing -- the
 * quickfix cleanup code frees the same allocation again. The fix
 * replaces the raw vim_free() calls with tagstack_clear_entry(), which
 * uses the VIM_CLEAR macro to free-and-NULL each pointer so any later
 * aliased free becomes a safe no-op.
 */
#include <stdlib.h>

typedef struct {
    char *tagname;
    char *user_data;
} tagstack_entry_T;

typedef struct {
    tagstack_entry_T w_tagstack[4];
    int w_tagstacklen;
} win_T;

/* real code: VIM_CLEAR-based helper (the FIX uses this instead) */
static void tagstack_clear_entry(tagstack_entry_T *tse)
{
    free(tse->tagname);
    tse->tagname = NULL;
    free(tse->user_data);
    tse->user_data = NULL;
}

/* Later cleanup of the window's quickfix list. In real Vim this can end
   up pointing at (sharing) tag-stack-derived string data; modeled here
   directly as freeing the same tagname pointer the tag stack just used. */
static void quickfix_free_for_window(win_T *wp)
{
    /* DOUBLE FREE if win_free()'s tagstack loop already freed this
       pointer without NULLing it */
    free(wp->w_tagstack[0].tagname);
}

/* real code: win_free() */
static void win_free(win_T *wp)
{
    int i;

    /* --- BEFORE (vulnerable) snippet begins --- */
    for(i = 0; i < wp->w_tagstacklen; ++i) {
        free(wp->w_tagstack[i].tagname);
        free(wp->w_tagstack[i].user_data);
        /* BUG: tagname/user_data are not set to NULL here, unlike
           tagstack_clear_entry() which uses VIM_CLEAR to free-and-NULL */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */

    quickfix_free_for_window(wp); /* may alias wp->w_tagstack[0].tagname */
}

void simulate_vim_window_close_double_free(void)
{
    win_T wp;
    wp.w_tagstacklen = 1;
    wp.w_tagstack[0].tagname = malloc(8);
    wp.w_tagstack[0].user_data = malloc(8);

    win_free(&wp); /* frees tagname, then quickfix path frees it again */
    (void)tagstack_clear_entry; /* the actual fix, unused on this path */
}
