/*
 * Repo: modelica/Reference-FMUs (the Modelica Association / FMI
 * Standard's official reference implementation of the FMI
 * co-simulation/model-exchange standard, used throughout the
 * automotive and simulation industry)
 * Commit: ff49eccacbe68bb63ec789892121f3b2190dde0d ("Use xmlFree()
 * instead of free() in ModelDescription.c (#520)")
 * CVE: none
 * Original file: fmusim/FMIModelDescription.c
 * Original function: getBooleanAttribute() (one of ~10 identical
 * call sites the same commit fixes throughout the file)
 *
 * Bug: when parsing an FMU's modelDescription.xml, every attribute
 * reader fetches the attribute's value through libxml2's
 * `xmlGetProp()`, which -- per libxml2's own documented API contract
 * -- returns memory owned by libxml2's allocator and "must be freed
 * by the caller" using `xmlFree()`, NOT the plain C library `free()`:
 *
 *     static bool getBooleanAttribute(const xmlNodePtr node, const char* name) {
 *         char* literal = (char*)xmlGetProp(node, (xmlChar*)name);
 *         bool value = literal && (strcmp(literal, "true") == 0 || strcmp(literal, "1") == 0);
 *         free(literal);
 *         return value;
 *     }
 *
 * `xmlFree()` is not guaranteed to be a direct alias for the
 * platform's `free()`: libxml2 supports (and some downstream
 * distributions/builds enable) `xmlMemSetup()` to redirect its
 * internal allocator to a custom implementation entirely, and on
 * Windows, a libxml2 built as a separate DLL can carry its own CRT
 * heap distinct from the calling executable's. In either case,
 * releasing an `xmlGetProp()` result with the wrong allocator's
 * `free()` is a CWE-762 mismatched allocation/deallocation routine
 * bug -- and it is not merely a style nit: it is real, corrupting
 * heap-bookkeeping-inconsistency-causing undefined behavior per both
 * libraries' documented contracts, exactly like the sibling
 * `g_try_malloc()`/`free()` (gdk-pixbuf) and `curl_maprintf()`/
 * `tool_safefree()` (curl) mismatches already in this corpus. The fix
 * is a one-word change to `xmlFree(literal);` at every one of the
 * ~10 affected call sites in this file.
 *
 * Fragment note: as in the sibling fragments, `xmlGetProp()`/
 * `xmlFree()` are modeled as a minimal tracked allocator (mirroring
 * libxml2's real `xmlMemSetup()`-redirectable allocator), so that
 * releasing one of its blocks via a raw, pool-unaware `free()` is
 * visibly wrong: `free()` never clears the allocator's own live-block
 * bookkeeping for that pointer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define TRACK_CAP 8

typedef struct { char name[32]; char *value; } xmlAttr;
typedef struct { xmlAttr *attrs; int nattrs; } xmlNodeStub;
typedef xmlNodeStub *xmlNodePtr;
typedef unsigned char xmlChar;

/* Minimal stand-in for libxml2's own allocator: tracks every live
 * block it handed out, exactly as a custom xmlMemSetup() backend
 * would. */
typedef struct { void *live[TRACK_CAP]; int count; } libxml2_alloc_tracker_t;
static libxml2_alloc_tracker_t libxml2_heap = { .count = 0 };

static void *xml_tracked_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) {
        memcpy(p, s, n);
        if (libxml2_heap.count < TRACK_CAP)
            libxml2_heap.live[libxml2_heap.count++] = p;
    }
    return p;
}

/* xmlGetProp(): returns a newly allocated copy of the attribute's
 * value, owned by libxml2's allocator family. */
static char *xmlGetProp(xmlNodePtr node, const xmlChar *name)
{
    for (int i = 0; i < node->nattrs; i++)
        if (strcmp(node->attrs[i].name, (const char *) name) == 0)
            return xml_tracked_strdup(node->attrs[i].value);
    return NULL;
}

/* Correct release: must go through libxml2's own allocator so its
 * bookkeeping stays consistent. */
static void xmlFree(void *p)
{
    for (int i = 0; i < libxml2_heap.count; i++) {
        if (libxml2_heap.live[i] == p) {
            libxml2_heap.live[i] = libxml2_heap.live[--libxml2_heap.count];
            break;
        }
    }
    free(p);
}

/* --- BEFORE (vulnerable) snippet begins: fmusim/FMIModelDescription.c --- */
static bool getBooleanAttribute(const xmlNodePtr node, const char *name)
{
    char *literal = (char *) xmlGetProp(node, (xmlChar *) name);
    bool value = literal && (strcmp(literal, "true") == 0 || strcmp(literal, "1") == 0);
    /* CWE-762: `literal` was obtained from xmlGetProp() (libxml2's
     * allocator family), not the plain C library allocator -- this
     * releases it with the wrong deallocation function, bypassing
     * libxml2's own allocator bookkeeping for the block. */
    free(literal);
    return value;
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    xmlAttr attrs[1] = { { .name = "visible", .value = "true" } };
    xmlNodeStub node = { .attrs = attrs, .nattrs = 1 };

    bool visible = getBooleanAttribute(&node, "visible");

    printf("visible=%d, libxml2_heap still tracks %d live block(s) after "
           "getBooleanAttribute() used free() instead of xmlFree()\n",
           visible, libxml2_heap.count);

    return 0;
}
