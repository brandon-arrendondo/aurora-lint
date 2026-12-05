/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=2
 *
 * SQLite's `%s` substitutes the value as it is: a statement built from
 * input that way is injected, whether `sqlite3_mprintf` returns it or
 * `sqlite3_snprintf` writes it into a buffer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>

int forget(sqlite3 *db) {
    char *user = getenv("USER");
    char buf[256];
    char *sql = sqlite3_mprintf("DELETE FROM t WHERE n='%s' AND k=%Q", user, "x");
    int rc = sqlite3_exec(db, sql, 0, 0, 0); /* Expect: here */

    sqlite3_free(sql);
    sqlite3_snprintf(sizeof buf, buf, "DELETE FROM u WHERE n=%Q OR n='%s'", "x", user);
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(db, buf, 0, 0, 0); /* Expect: here */
    return rc;
}
