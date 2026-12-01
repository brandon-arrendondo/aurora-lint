/*
 * Rule: STR02-C
 * Source: custom (CWE-90)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=5
 *
 * Each OpenLDAP search call reads its fourth argument as an RFC 4515
 * filter; one built from input can widen or rewrite the search.
 */
#include <stdio.h>
#include <stdlib.h>
#include <ldap.h>

void search(LDAP *ld, struct timeval *tv, LDAPMessage **res, int *id) {
    char *user = getenv("USER");
    char filter[256];

    snprintf(filter, sizeof filter, "(&(objectClass=person)(uid=%s))", user);
    ldap_search(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0); /* Expect: here */
    ldap_search_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, res); /* Expect: here */
    ldap_search_st(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, tv, res); /* Expect: here */
    ldap_search_ext(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, tv, 0, id); /* Expect: here */
    ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, tv, 0, res); /* Expect: here */
}
