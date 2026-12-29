/*
 * Repo: vim/vim
 * Commit: ec66c41d84e574baf8009dbc0bd088d2bc5b2421 (patch 8.1.2136)
 * CVE: CVE-2019-20079
 * Original file: src/window.c
 * Original function: win_enter_ext()
 *
 * Bug: win_enter_ext() triggers WinNew/WinEnter autocommands
 * (apply_autocmds(...)) partway through switching the current window to
 * "wp". Autocommand script code run at that point is fully general Vim
 * script and is permitted to run ":quit"/":close" style commands, which
 * can close and free the very window "wp" that win_enter_ext() is in the
 * middle of entering. The original code kept using the local "wp"
 * pointer afterward (e.g. "if(bt_terminal(wp->w_buffer))") without
 * re-checking whether the autocommands had invalidated it, dereferencing
 * freed memory. The fix switches to reading through "curwin" (which is
 * kept correct by the window-closing code) instead of the possibly-freed
 * local "wp".
 */
#include <stdlib.h>

typedef struct buffer { int bt_terminal; } buf_T;
typedef struct window {
    buf_T *w_buffer;
} win_T;

static win_T *curwin;

/* Running WinEnter/WinNew autocommands is arbitrary script execution; it
   may issue a ":quit" that closes and frees "wp" (modeled directly here) */
static void apply_autocmds_stub(win_T *wp, int may_close_wp)
{
    if(may_close_wp) {
        free(wp);           /* the window (and its storage) is closed and freed */
        curwin = NULL;       /* real code updates curwin when a window closes */
    }
}

static int bt_terminal_stub(buf_T *buf) { return buf->bt_terminal; }

/* real code: win_enter_ext() */
int win_enter_ext(win_T *wp, int trigger_new_autocmds, int may_close_wp)
{
    int redraw_mode = 0;

    curwin = wp;

    if(trigger_new_autocmds)
        apply_autocmds_stub(wp, may_close_wp); /* may free "wp" */

    /* --- BEFORE (vulnerable) snippet begins --- */
    if(bt_terminal_stub(wp->w_buffer))
        /* UAF: "wp" may have just been freed by the autocommands run
           above; must use curwin (kept valid) instead */
        redraw_mode = 1;
    /* --- BEFORE (vulnerable) snippet ends --- */

    return redraw_mode;
}
