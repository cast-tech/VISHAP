/*
 * Repo: curl/curl
 * Commit: 9889db043393092e9d4b5a42720bba0b3d58deba
 * CVE: CVE-2018-1000121
 * Original file: lib/openldap.c
 * Original function: ldap_recv()
 *
 * Bug: ldap_recv() iterates over an LDAP entry's attributes with a loop
 * driven by ldap_get_attribute_ber(), storing each attribute's values
 * into `bvals` via an output parameter. The loop condition only checked
 * "rc == LDAP_SUCCESS" to decide whether to keep iterating -- but
 * ldap_get_attribute_ber() can return LDAP_SUCCESS while still leaving
 * `bvals` NULL for certain attributes (ones with no ber values). The
 * loop body then unconditionally dereferences `bvals` (e.g. iterating
 * `bvals[i]`), crashing on a NULL pointer when a malicious LDAP server
 * sends such an attribute -- reachable by any LDAP server curl connects
 * to via ldap:// or ldaps://.
 */
#include <stddef.h>

struct berval { int bv_len; char *bv_val; };
#define LDAP_SUCCESS 0
#define LDAP_NO_SUCH_ATTRIBUTE 1

/* Simulates ldap_get_attribute_ber(): can return LDAP_SUCCESS while
   leaving *bvalsp NULL for an attribute that has no values. */
static int ldap_get_attribute_ber_stub(int call_index, struct berval **bvalsp)
{
    if(call_index == 0) {
        *bvalsp = NULL; /* attribute present, but with no ber values */
        return LDAP_SUCCESS;
    }
    return LDAP_NO_SUCH_ATTRIBUTE; /* no more attributes */
}

/* real code: lib/openldap.c, ldap_recv() (relevant loop) */
static void process_ldap_entry(void)
{
    struct berval *bvals = NULL;
    int rc;
    int call_index = 0;

    /* --- BEFORE (vulnerable) snippet begins --- */
    for(rc = ldap_get_attribute_ber_stub(call_index++, &bvals);
        rc == LDAP_SUCCESS;
        rc = ldap_get_attribute_ber_stub(call_index++, &bvals)) {
        int i;

        /* BUG: rc == LDAP_SUCCESS does not guarantee bvals != NULL;
           should also check "&& bvals" in the loop condition */
        for(i = 0; bvals[i].bv_val; i++) {
            /* process bvals[i] */
        }
    }
    /* --- BEFORE (vulnerable) snippet ends --- */
}

void simulate_ldap_attribute_without_values(void)
{
    process_ldap_entry();
}
