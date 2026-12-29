/*
 * Repo: OpenSC/OpenSC
 * Commit: 79189e1fb06348819b831d9f2c153d1f1afe29c1
 *   ("card-piv: fixed memory leak", fixes oss-fuzz issue 559397012)
 * CVE: none
 * Original file: src/libopensc/card-piv.c
 * Original function: piv_find_aid()
 *
 * Bug: piv_find_aid() probes a PIV (Personal Identity Verification)
 * smart card's AID response for an optional "Application Label" TLV
 * (tag 0x50) and, when present, caches a copy of it on the driver's
 * private data:
 *
 *     al_label = sc_asn1_find_tag(card->ctx, tag, taglen, 0x50, &al_labellen);
 *     if (al_label != NULL) {
 *         if ((priv->al_label = malloc(al_labellen)) == NULL) {
 *             LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
 *         }
 *         memcpy(priv->al_label, al_label, al_labellen);
 *         priv->al_labellen = (int)al_labellen;
 *     }
 *
 * `priv->al_label` is unconditionally overwritten with a fresh
 * `malloc()` every time this branch runs, with no check for -- and no
 * `free()` of -- whatever it already pointed to. piv_find_aid() is
 * not a run-once constructor: it re-runs card/AID (re-)matching
 * whenever the driver needs to re-establish which PIV applet variant
 * it is talking to (e.g. across a card reset, or a re-probe after an
 * ambiguous first match), and any card that returns an Application
 * Label TLV keeps taking this branch on each such re-run. Every call
 * after the first leaks the previous `priv->al_label` allocation.
 * Fixed by adding `free(priv->al_label);` immediately before the
 * `malloc()`.
 */
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char *al_label;
    int al_labellen;
} piv_private_data_t;

/* --- BEFORE (vulnerable) snippet begins: card-piv.c:piv_find_aid() --- */
static int
piv_find_aid_cache_label(piv_private_data_t *priv, const unsigned char *al_label,
                          size_t al_labellen)
{
    if (al_label != NULL) {
        /* CWE-401: no free(priv->al_label) before this reassignment --
         * on any call after the first that finds an Application Label
         * TLV, the previous allocation becomes unreachable. */
        if ((priv->al_label = malloc(al_labellen)) == NULL)
            return -1;
        memcpy(priv->al_label, al_label, al_labellen);
        priv->al_labellen = (int)al_labellen;
    }
    return 0;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    piv_private_data_t priv;
    memset(&priv, 0, sizeof(priv));

    unsigned char label1[] = "PIV Card Application";
    unsigned char label2[] = "PIV Card Application (re-probed)";

    /* First call: driver's initial AID match. */
    piv_find_aid_cache_label(&priv, label1, sizeof(label1));

    /* Second call: a re-probe after a card reset / ambiguous first
     * match -- entirely ordinary driver behavior for cards whose AID
     * response always carries the Application Label TLV. Leaks the
     * allocation from the first call. */
    piv_find_aid_cache_label(&priv, label2, sizeof(label2));

    free(priv.al_label); /* only the 2nd allocation is ever freed */
    return 0;
}
