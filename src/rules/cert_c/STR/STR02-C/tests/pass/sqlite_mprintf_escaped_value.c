/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * SQLite's `%q` and `%Q` conversions escape the value for an SQL string
 * literal, and `%d` writes only digits, so the statement they build
 * carries no injected SQL.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>

int forget(sqlite3 *db, int id) {
    char *user = getenv("USER");
    char buf[256];
    char *sql = sqlite3_mprintf("DELETE FROM t WHERE n=%Q AND id=%d", user, id);
    int rc = sqlite3_exec(db, sql, 0, 0, 0);

    sqlite3_free(sql);
    sqlite3_snprintf(sizeof buf, buf, "DELETE FROM u WHERE n='%q'", user);
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(db, buf, 0, 0, 0);
    return rc;
}
