/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * The compliant form: a literal statement with a placeholder, and the
 * input bound to it.
 */
#include <stdlib.h>
#include <sqlite3.h>

int lookup(sqlite3 *db, sqlite3_stmt **stmt) {
    char *name = getenv("USER");
    int rc = sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name=?", -1, stmt, 0);
    if (rc != SQLITE_OK)
        return rc;
    return sqlite3_bind_text(*stmt, 1, name, -1, SQLITE_STATIC);
}
