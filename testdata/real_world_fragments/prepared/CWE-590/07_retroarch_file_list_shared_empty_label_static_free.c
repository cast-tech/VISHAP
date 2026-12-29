/*
 * Repo: libretro/RetroArch
 * Commit: c1b072a3e3b9c97c29aef84e2030a06a565995d5 ("file_list: route
 * label release through the list, not free()")
 * CVE: none
 * Original files: libretro-common/lists/file_list.c (the shared-buffer
 * mechanism), menu/drivers/materialui.c, menu/drivers/ozone.c,
 * menu/drivers/xmb.c (the vulnerable direct free() call sites)
 * Original functions: file_list_strdup()/file_list_strfree() (added by
 * the fix), materialui_preswitch_tabs(), ozone_change_tab(),
 * xmb_parse_menu_entry_action()/xmb_list_cache() (the call sites)
 *
 * Bug: file_list.c hands out entry labels via file_list_strdup(). Since
 * a directory listing labels EVERY entry with an empty string, and
 * each used to cost its own malloc() for a single NUL byte, the
 * project optimized this so all empty labels instead share ONE static
 * buffer:
 *
 *     static char file_list_empty_str[1] = "";
 *     static char *file_list_strdup(const char *s) {
 *         if (!s) return NULL;
 *         if (!*s) return file_list_empty_str;   -- shared, not malloc'd
 *         return strdup(s);
 *     }
 *
 * `file_list_empty_str` is a plain static array, never returned by
 * malloc(). Internally, file_list.c always releases labels through
 * file_list_strfree(), which correctly guards against this:
 * `if (s && s != file_list_empty_str) free(s);`. However, several menu
 * drivers (xmb, ozone, materialui) relabel the top of the menu stack
 * by calling free() DIRECTLY on the existing label, bypassing that
 * guard entirely:
 *
 *     if (menu_stack->list[stack_size - 1].label)
 *         free(menu_stack->list[stack_size - 1].label);
 *     menu_stack->list[stack_size - 1].label = NULL;
 *
 * If that entry's label happens to be the shared `file_list_empty_str`
 * buffer (any entry ever appended with label ""), this calls free() on
 * a static array -- not heap memory -- a direct CWE-590 violation:
 * "AddressSanitizer: attempting free on address which was not
 * malloc()-ed ... SUMMARY: AddressSanitizer: bad-free". The fix adds
 * file_list_free_label()/file_list_set_label_at_offset() helpers that
 * route every external release through file_list_strfree()'s guard,
 * and updates all four call sites to use them instead of a bare
 * free().
 *
 * Verification: the fragment below was compiled and run under
 * -fsanitize=address; ASan reports "attempting free on address which
 * was not malloc()-ed" pointing at the direct `free(label)` call when
 * relabelling an entry that holds the shared empty-string buffer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- BEFORE (vulnerable) snippet begins: libretro-common/lists/file_list.c --- */
/* Empty labels are handed out from one shared static buffer instead of
 * a per-entry malloc(), exactly as in the real file_list.c. */
static char file_list_empty_str[1] = "";

static char *file_list_strdup(const char *s)
{
    if (!s)
        return NULL;
    if (!*s)
        return file_list_empty_str; /* shared, NOT malloc()'d */
    return strdup(s);
}

typedef struct
{
    char *label;
} file_list_entry_t;

typedef struct
{
    file_list_entry_t *list;
    size_t size;
} file_list_t;

static void file_list_append(file_list_t *fl, const char *label)
{
    fl->list = realloc(fl->list, (fl->size + 1) * sizeof(*fl->list));
    fl->list[fl->size].label = file_list_strdup(label);
    fl->size++;
}

/* Menu-driver relabel pattern, reproduced verbatim from
 * materialui_preswitch_tabs()/ozone_change_tab()/xmb_list_cache(): the
 * old label is free()'d directly, with no check for the shared empty
 * buffer. */
static void menu_driver_relabel_stack_top(file_list_t *menu_stack,
                                           const char *new_label)
{
    size_t stack_size = menu_stack->size;

    if (stack_size < 1)
        return;

    /* CWE-590: if list[stack_size-1].label == file_list_empty_str, this
     * frees a static array, not a heap allocation. */
    if (menu_stack->list[stack_size - 1].label)
        free(menu_stack->list[stack_size - 1].label);
    menu_stack->list[stack_size - 1].label = NULL;

    menu_stack->list[stack_size - 1].label = strdup(new_label);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    file_list_t menu_stack;

    memset(&menu_stack, 0, sizeof(menu_stack));

    /* A directory listing labels this entry "" -- it gets the shared
     * file_list_empty_str buffer, not a private allocation. */
    file_list_append(&menu_stack, "");

    /* Relabelling the stack top (e.g. switching menu tabs) frees the
     * shared static buffer directly. */
    menu_driver_relabel_stack_top(&menu_stack, "Main Menu");

    printf("relabeled to: %s\n", menu_stack.list[0].label);

    free(menu_stack.list[0].label);
    free(menu_stack.list);
    return 0;
}
