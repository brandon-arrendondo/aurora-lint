/*
 * Rule: STR02-C
 * Source: custom (CWE-90)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * The value is checked against a character allow-list, with an early
 * exit on failure, before it is placed in the filter.
 */
#include <ctype.h>
#include <stdio.h>
#include <ldap.h>

static int valid_uid(const char *s) {
    for (; *s; s++)
        if (!isalnum((unsigned char)*s))
            return 0;
    return 1;
}

int search(LDAP *ld, const char *user, LDAPMessage **res) {
    char filter[256];

    if (!valid_uid(user))
        return -1;
    snprintf(filter, sizeof filter, "(uid=%s)", user);
    return ldap_search_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, res);
}
