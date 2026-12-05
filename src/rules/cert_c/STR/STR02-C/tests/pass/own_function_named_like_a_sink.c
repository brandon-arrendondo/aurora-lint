/*
 * Rule: STR02-C
 * Source: custom (CWE-90, CWE-89)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * A file that defines its own function under a sink's name calls that
 * function, not the library's: `ldap_search` here searches an in-memory
 * table and `sqlite3_exec` only records the text it is given.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    const char *dn;
    const char *uid;
};

static struct entry entries[8];
static char journal[1024];

static int ldap_search(struct entry *table, const char *base, int scope, const char *uid) {
    int i;

    (void)base;
    (void)scope;
    for (i = 0; i < 8; i++) {
        if (table[i].uid && strcmp(table[i].uid, uid) == 0)
            return i;
    }
    return -1;
}

int sqlite3_exec(void *db, const char *text, void *cb, void *arg, char **err) {
    (void)db;
    (void)cb;
    (void)arg;
    (void)err;
    strncat(journal, text, sizeof journal - strlen(journal) - 1);
    return 0;
}

int lookup(void) {
    char *user = getenv("USER");
    char line[256];

    snprintf(line, sizeof line, "uid=%s", user);
    sqlite3_exec(0, line, 0, 0, 0);
    return ldap_search(entries, "dc=example,dc=com", 2, user);
}
