/*
 * Repo: vim/vim
 * Commit: 15d9890eee53afc61eb0a03b878a19cb5672f732 (patch 8.2.3582)
 * CVE: CVE-2021-3928
 * Original file: src/spellsuggest.c
 * Original function: suggest_trie_walk()
 *
 * Bug: while walking the spell-suggestion trie, suggest_trie_walk()
 * builds up a `preword` buffer character by character as it explores
 * candidate corrections. In one branch, it unconditionally computes
 * "p = preword + STRLEN(preword)" and then steps `p` backward one
 * character with MB_PTR_BACK(preword, p) to drop the last character of
 * preword. It never checked whether `preword` was still empty at that
 * point (STRLEN(preword) == 0, i.e. *preword == NUL, its buffer bytes
 * beyond the terminator never having been written for this suggestion
 * attempt). When empty, `p` starts equal to `preword` itself, and
 * MB_PTR_BACK() walks it backward past the start of the buffer, reading
 * uninitialized memory before/around the buffer to decide how far back
 * to step -- reachable from `z=` spell-suggestion on certain single-word
 * inputs.
 */
#include <string.h>

#define NUL '\0'

typedef unsigned char char_u;

/* Simplified stand-in for spell_iswordp(): real check is locale/spell
   table aware; irrelevant to the uninitialized-read bug itself. */
static int spell_iswordp_stub(char_u *p) { return (*p != ' '); }

/* Simplified stand-in for MB_PTR_BACK(): steps `p` back one character.
   In the real (multi-byte-aware) macro, stepping back from the very
   start of the buffer reads memory before it to determine character
   boundaries -- here modeled directly as reading *(p - 1). */
static char_u *mb_ptr_back_stub(char_u *base, char_u *p)
{
    (void)base;
    /* UNINIT/OOB READ: if p == base (preword is empty), this reads the
       byte immediately before the start of the preword buffer */
    if(*(p - 1) != 0)
        return p - 1;
    return p - 1;
}

/* real code: suggest_trie_walk() (relevant fragment) */
static void suggest_trie_walk_step(char_u *fword, int fidx, char_u *preword)
{
    char_u *p;

    p = fword + fidx;
    p = p - 1; /* MB_PTR_BACK(fword, p) on the "fword" side, unaffected by this bug */

    /* --- BEFORE (vulnerable) snippet begins --- */
    if(!spell_iswordp_stub(p))
    {
        p = preword + strlen((char *)preword);
        /* BUG: no check that preword is non-empty before stepping back;
           when preword is still empty (*preword == NUL), `p` equals
           `preword` and the next line reads before the start of the
           buffer / uninitialized memory */
        p = mb_ptr_back_stub(preword, p);
        *p = NUL; /* drop the last character added to preword so far */
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

void simulate_spell_suggest_empty_preword(void)
{
    char_u fword[] = "these";
    char_u preword[80];
    preword[0] = NUL; /* still empty: no characters added to the suggestion yet */

    suggest_trie_walk_step(fword, 4, preword);
}
