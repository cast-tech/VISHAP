/*
 * Repo: libxml2 (GNOME/libxml2)
 * Commit: 8c8753ad5280ee13aee5eec9b0f6eee2ed920f57 (and follow-up
 *         858ca26c0689161a6b903a6682cc8a1cc10a0ea8 for the 2.12 branch)
 * CVE: CVE-2025-24928
 * Original file: valid.c
 * Original function: xmlSnprintfElements() (called from
 *                     xmlValidateElementContent() with a 5000-byte stack
 *                     buffer `char list[5000];`)
 *
 * Bug: xmlSnprintfElements() dumps a list of DTD content-model element
 * names into a caller-supplied fixed-size buffer for an error message. Per
 * element it does two separate remaining-space checks before two separate
 * strcat() calls: one guarding the namespace-prefix + ':' text, and a
 * second guarding the element-name text. Both checks reuse the SAME `len`
 * value (captured once at the top of the loop, i.e. BEFORE either strcat
 * of this iteration has run) -- so the second check for the name doesn't
 * know that `buf` already grew by strlen(prefix)+1 bytes from the first
 * strcat(). Since the check systematically under-counts consumed space, it
 * can pass even when there is not truly `xmlStrlen(name)+10` bytes left,
 * letting each element with a namespaced name overflow the buffer by
 * (prefix length + 1). Attacker-controlled DTD element/namespace-prefix
 * names (from an untrusted document or untrusted DTD) directly reach this
 * path via DTD content-model validation error reporting, corrupting the
 * caller's `list[5000]` stack buffer.
 */
#include <cstring>
#include <cstdlib>

typedef unsigned char xmlChar;

typedef enum { XML_ELEMENT_NODE = 1, XML_TEXT_NODE = 3 } xmlElementType;

typedef struct xmlNs {
    xmlChar *prefix;
} xmlNs;

typedef struct xmlNode {
    xmlElementType type;
    xmlChar *name;
    xmlNs *ns;
    struct xmlNode *next;
} xmlNode;
typedef xmlNode *xmlNodePtr;

static int xmlStrlen(const xmlChar *s) { return s ? (int)strlen((const char *)s) : 0; }
static int xmlIsBlankNode(xmlNodePtr n) { (void)n; return 0; }

/* Reconstructed near-verbatim from libxml2 valid.c (pre-fix). Only the
 * XML_ELEMENT_NODE case (the vulnerable one) and enough of the loop shape
 * to reproduce the stale-length-check bug are kept. */
static void xmlSnprintfElements(char *buf, int size, xmlNodePtr node, int glob)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    xmlNodePtr cur;
    int len;

    if (node == NULL) return;
    if (glob) strcat(buf, "(");
    cur = node;
    while (cur != NULL) {
        len = strlen(buf);
        if (size - len < 50) {
            if ((size - len > 4) && (buf[len - 1] != '.'))
                strcat(buf, " ...");
            return;
        }
        switch (cur->type) {
            case XML_ELEMENT_NODE:
                if ((cur->ns != NULL) && (cur->ns->prefix != NULL)) {
                    if (size - len < xmlStrlen(cur->ns->prefix) + 10) {
                        if ((size - len > 4) && (buf[len - 1] != '.'))
                            strcat(buf, " ...");
                        return;
                    }
                    strcat(buf, (char *)cur->ns->prefix);
                    strcat(buf, ":");
                    /* BUG: `len` above was captured BEFORE this strcat();
                       the check below still uses that stale, smaller
                       "consumed so far" value, so it under-estimates how
                       full `buf` really is by (prefix length + 1) bytes. */
                }
                if (size - len < xmlStrlen(cur->name) + 10) { /* uses stale len */
                    if ((size - len > 4) && (buf[len - 1] != '.'))
                        strcat(buf, " ...");
                    return;
                }
                strcat(buf, (char *)cur->name); /* can overflow `buf` */
                if (cur->next != NULL)
                    strcat(buf, " ");
                break;
            default:
                break;
        }
        cur = cur->next;
    }
    if (glob) strcat(buf, ")");
    /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_bug(void)
{
    char list[5000]; /* caller's stack buffer, per xmlValidateElementContent() */
    list[0] = 0;

    /* An attacker-controlled DTD/document supplies many sibling elements
       each with a long namespace prefix, chaining small per-element
       overflows of the stale-length-check into a large stack corruption. */
    xmlNs ns;
    ns.prefix = (xmlChar *)"a-very-long-attacker-chosen-namespace-prefix-repeated-to-pad-length";

    xmlNode nodes[64];
    for (int i = 0; i < 64; i++) {
        nodes[i].type = XML_ELEMENT_NODE;
        nodes[i].name = (xmlChar *)"elementname";
        nodes[i].ns = &ns;
        nodes[i].next = (i + 1 < 64) ? &nodes[i + 1] : NULL;
    }

    xmlSnprintfElements(list, 5000, &nodes[0], 1);
    return 0;
}
