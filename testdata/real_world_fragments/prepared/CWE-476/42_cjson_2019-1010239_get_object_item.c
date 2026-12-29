/*
 * Repo: DaveGamble/cJSON
 * Commit: be749d7efa7c9021da746e685bd6dec79f9dd99b
 * CVE: CVE-2019-1010239
 * NVD CWE: CWE-476
 * Original file: cJSON.c
 * Original function: get_object_item
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): DaveGamble/cJSON cJSON 1.7.8 is affected by: Improper Check for Unusual or Exceptional Conditions. The impact is: Null dereference, so attack can cause denial of service. The component is: cJSON_GetObjectItemCaseSensitive() function. The attack vector is: crafted json file. The fixed version is: 1.7.9 and later.
 * Fix (changed lines, for reference):
 *   -         while ((current_element != NULL) && (strcmp(name, current_element->string) != 0))
 *   +         while ((current_element != NULL) && (current_element->string != NULL) && (strcmp(name, current_element
 *   +     if ((current_element == NULL) || (current_element->string == NULL)) {
 *   +         return NULL;
 *   +     }
 *   +
 *
 * Rebuild note (benchmark fix): the auto-extracted version omitted cJSON's
 * own struct layout and case_insensitive_strcmp() helper entirely (both
 * verbatim from the real cJSON.h/cJSON.c at this commit), plus a driver.
 * The function itself is unchanged.
 */
#include <string.h>
#include <ctype.h>

typedef int cJSON_bool;

typedef struct cJSON {
    struct cJSON *next;
    struct cJSON *prev;
    struct cJSON *child;
    int type;
    char *valuestring;
    int valueint;
    double valuedouble;
    char *string;
} cJSON;

/* Real cJSON.c internal helper (case-insensitive key comparison). */
static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)
{
    if ((string1 == NULL) || (string2 == NULL))
    {
        return 1;
    }
    if (string1 == string2)
    {
        return 0;
    }
    for (; tolower(*string1) == tolower(*string2); (void)string1++, string2++)
    {
        if (*string1 == '\0')
        {
            return 0;
        }
    }
    return tolower(*string1) - tolower(*string2);
}

static cJSON *get_object_item(const cJSON * const object, const char * const name, const cJSON_bool case_sensitive)
{
    cJSON *current_element = NULL;

    if ((object == NULL) || (name == NULL))
    {
        return NULL;
    }

    current_element = object->child;
    if (case_sensitive)
    {
        while ((current_element != NULL) && (strcmp(name, current_element->string) != 0))
        {
            current_element = current_element->next;
        }
    }
    else
    {
        while ((current_element != NULL) && (case_insensitive_strcmp((const unsigned char*)name, (const unsigned char*)(current_element->string)) != 0))
        {
            current_element = current_element->next;
        }
    }

    return current_element;
}

int reproduce_bug(void)
{
    /* A crafted JSON array whose element has no key name - the real CVE's
       attack vector: a non-object container's children legitimately have
       string == NULL. */
    cJSON element;
    cJSON object;

    element.next = NULL;
    element.prev = &element;
    element.child = NULL;
    element.type = 0;
    element.valuestring = NULL;
    element.valueint = 0;
    element.valuedouble = 0;
    element.string = NULL; /* crafted: no key name on this element */

    object.next = NULL;
    object.prev = &object;
    object.child = &element;
    object.type = 0;
    object.valuestring = NULL;
    object.valueint = 0;
    object.valuedouble = 0;
    object.string = NULL;

    return get_object_item(&object, "name", 1) != NULL;
}
