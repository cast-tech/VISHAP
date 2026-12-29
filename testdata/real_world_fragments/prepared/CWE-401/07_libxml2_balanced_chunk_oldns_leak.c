/*
 * Repo: libxml2
 * Commit: 5a02583c7e683896d84878bd90641d8d9b0d0549
 * CVE: none (GNOME libxml2 issue #82, found with libFuzzer)
 * Original file: parser.c
 * Original function: xmlParseBalancedChunkMemoryRecover()
 *
 * Bug: when the caller-supplied `doc` is NULL, a temporary `newDoc` is
 * created to hold parsing state; xmlTreeEnsureXMLDecl() can create a
 * namespace list stored in newDoc->oldNs, owned solely by newDoc in this
 * case. On cleanup, the code unconditionally executed
 * `newDoc->oldNs = NULL;` before `xmlFreeDoc(newDoc)`. When doc == NULL,
 * that NULLing throws away the only reference to the namespace list before
 * xmlFreeDoc() gets a chance to free it -- a memory leak. (When doc !=
 * NULL, the namespace list is aliased into the caller's `doc` and NULLing
 * it here is required to avoid a double free -- but the fix must be
 * conditional on doc, not unconditional.)
 */
#include <stdlib.h>

typedef struct _xmlNs xmlNs;
struct _xmlNs {
    xmlNs *next;
    char *href;
};

typedef struct _xmlDoc xmlDoc;
struct _xmlDoc {
    void *intSubset;
    void *extSubset;
    xmlNs *oldNs; /* linked list of namespace declarations owned by this doc */
};
typedef xmlDoc *xmlDocPtr;

static void xmlFreeNsList(xmlNs *ns)
{
    xmlNs *next;
    while (ns) {
        next = ns->next;
        free(ns->href);
        free(ns);
        ns = next;
    }
}

static void xmlFreeDoc(xmlDocPtr doc)
{
    if (doc == NULL) return;
    if (doc->oldNs != NULL)
        xmlFreeNsList(doc->oldNs); /* not reached: oldNs was pre-NULLed below */
    free(doc);
}

typedef struct _xmlParserCtxt xmlParserCtxt;
static void xmlFreeParserCtxt(xmlParserCtxt *ctxt) { free(ctxt); }

int xmlParseBalancedChunkMemoryRecover_cleanup(xmlDocPtr doc, xmlParserCtxt *ctxt,
                                                xmlDocPtr newDoc, int ret)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    xmlFreeParserCtxt(ctxt);
    newDoc->intSubset = NULL;
    newDoc->extSubset = NULL;
    newDoc->oldNs = NULL;   /* leaks newDoc's own namespace list when doc == NULL */
    xmlFreeDoc(newDoc);

    return(ret);
    /* --- BEFORE (vulnerable) snippet ends --- */
    (void)doc;
}
