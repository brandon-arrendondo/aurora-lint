/*
 * Rule: STR02-C
 * Source: custom (CWE-90)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * The value is escaped for an RFC 4515 filter before it is placed in
 * one, so only the escaped copy reaches the search.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ldap.h>

int search(LDAP *ld, LDAPMessage **res) {
    char *user = getenv("USER");
    struct berval in, out;
    char filter[256];
    int rc;

    in.bv_val = user;
    in.bv_len = strlen(user);
    if (ldap_bv2escaped_filter_value(&in, &out) != 0)
        return -1;
    snprintf(filter, sizeof filter, "(uid=%s)", out.bv_val);
    rc = ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, NULL, 0, res);
    ber_memfree(out.bv_val);
    return rc;
}
