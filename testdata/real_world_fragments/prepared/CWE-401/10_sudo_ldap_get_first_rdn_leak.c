/*
 * Repo: sudo
 * Commit: 41c4b826b8b0319826c41e96868c7113dff20873
 * CVE: none (found by Joshua Rogers)
 * Original file: plugins/sudoers/ldap.c
 * Original function: sudo_ldap_get_first_rdn()
 *
 * Bug: `edn` (a NULL-terminated array of malloc'd strings produced by
 * exploding the entry's DN, normally released with ldap_value_free())
 * is used only to hand back its first element, `edn[0]`, as the RDN.
 * The function returned `edn[0]` directly and never freed the `edn`
 * array or its other elements, leaking the whole exploded-DN array
 * every time it was called successfully.
 */
#include <stdlib.h>
#include <string.h>

typedef struct ldap_st LDAP;
typedef struct ldapmsg_st LDAPMessage;

#define LDAP_SUCCESS 0
#define LDAP_NO_MEMORY (-4)

static char *ldap_get_dn(LDAP *ld, LDAPMessage *entry)
{ (void)ld; (void)entry; return strdup("cn=test,dc=example,dc=com"); }
static void ldap_memfree(char *p) { free(p); }
static char **ldap_explode_dn(const char *dn, int notypes)
{
    (void)dn; (void)notypes;
    char **edn = malloc(3 * sizeof(char *));
    edn[0] = strdup("cn=test");
    edn[1] = strdup("dc=example,dc=com");
    edn[2] = NULL;
    return edn;
}
static void ldap_value_free(char **vals)
{
    size_t i;
    if (!vals) return;
    for (i = 0; vals[i]; i++) free(vals[i]);
    free(vals);
}

char *sudo_ldap_get_first_rdn(LDAP *ld, LDAPMessage *entry, int *rc)
{
    char *dn, **edn;

    /* --- BEFORE (vulnerable) snippet begins --- */
    if ((dn = ldap_get_dn(ld, entry)) == NULL) {
        *rc = LDAP_NO_MEMORY;
        return NULL;
    }
    edn = ldap_explode_dn(dn, 1);
    ldap_memfree(dn);
    if (edn == NULL) {
        *rc = LDAP_NO_MEMORY;
        return NULL;
    }
    *rc = LDAP_SUCCESS;
    return edn[0];              /* leaks the `edn` array and edn[1..] strings */
    /* --- BEFORE (vulnerable) snippet ends --- */
}
