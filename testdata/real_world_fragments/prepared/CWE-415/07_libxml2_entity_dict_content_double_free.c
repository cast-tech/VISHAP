/*
 * Repo: libxml2 (gitlab.gnome.org/GNOME/libxml2)
 * Commit: 1b41ec4e9433b05bb0376be4725804c54ef1d80b
 * CVE: CVE-2022-40304
 * Original file: entities.c
 * Original function: xmlFreeEntity() / xmlCreateEntity()
 *
 * Bug: entity->content can be either a privately owned allocation
 * (xmlStrndup'd) or a pointer into a shared, ref-counted "dict" string
 * interning table (xmlDictLookup), depending on its length and whether a
 * dict is in use. xmlFreeEntity() only calls xmlFree(entity->content)
 * when xmlDictOwns(dict, entity->content) says the dict does *not* own
 * it, to avoid freeing memory the dict (and potentially other entities)
 * still reference. Separately, when an entity-reference cycle is
 * detected elsewhere in the parser, the entity's content buffer is
 * "cleared" in place by writing a NUL into its first byte -- treating it
 * as exclusively owned, mutable memory. When that content buffer is
 * actually dict-owned (shared), this in-place write corrupts the dict's
 * hash-table entry for it. The corrupted entry can then cause
 * xmlDictOwns() to incorrectly report "not owned by the dict" for a
 * pointer that other entities still hold live references to, so more
 * than one entity ends up calling xmlFree() on the very same shared
 * content pointer -- a double free reachable from a crafted XML document
 * containing entity reference cycles.
 */
#include <stdlib.h>
#include <string.h>

typedef struct xml_dict { char *interned; } xmlDict;

typedef struct xml_entity {
    char *content;
    int content_is_dict_owned; /* tracks whether `content` aliases dict->interned */
} xmlEntity;

/* Simplified stand-in for xmlDictOwns(): should return true if `content`
   points into the dict's interned-string storage. In the real bug, dict
   corruption from the in-place NUL-write below can make this answer
   incorrectly. */
static int xmlDictOwns_stub(xmlDict *dict, const char *content)
{
    return dict != NULL && dict->interned == content;
}

/* real code path: entity reference cycle detection clears the entity's
   content buffer in place, assuming exclusive ownership */
static void clear_entity_content_on_cycle_detected(xmlEntity *ent)
{
    if(ent->content != NULL)
        ent->content[0] = '\0'; /* corrupts shared/dict-owned memory if
                                    content_is_dict_owned was true but the
                                    dict-corruption bug made xmlDictOwns()
                                    misreport it as privately owned */
}

/* real code: xmlFreeEntity() */
static void xmlFreeEntity(xmlEntity *entity, xmlDict *dict)
{
    /* --- BEFORE (vulnerable) snippet begins --- */
    if((entity->content != NULL) && (!xmlDictOwns_stub(dict, entity->content)))
        free((char *)entity->content);
        /* BUG: after dict corruption, xmlDictOwns_stub() (modeling the
           real xmlDictOwns()) can wrongly report "not dict-owned" for
           content that another entity is also about to free */
    /* --- BEFORE (vulnerable) snippet ends --- */
    free(entity);
}

void simulate_entity_cycle_double_free(void)
{
    xmlDict dict;
    char *shared_content = malloc(8);
    strcpy(shared_content, "abcd");
    dict.interned = shared_content; /* dict "owns" this string */

    xmlEntity e1, e2;
    e1.content = shared_content; /* both entities reference the same
                                     dict-interned content buffer */
    e2.content = shared_content;

    /* an entity reference cycle is detected while processing e1;
       real code clears e1's content in place, corrupting the dict entry
       that both e1 and e2's ownership checks depend on */
    clear_entity_content_on_cycle_detected(&e1);
    dict.interned = NULL; /* simulates the dict entry becoming corrupted /
                              no longer recognized as owning this pointer */

    xmlFreeEntity(&e1, &dict); /* frees shared_content (xmlDictOwns_stub
                                   now wrongly says "not dict-owned") */
    xmlFreeEntity(&e2, &dict); /* DOUBLE FREE: e2->content is the same
                                   shared_content pointer, already freed */
}
