/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=2
 *
 * The statement read from input runs before the buffer is rewritten with
 * a fixed one, so the later clean write does not make the earlier call
 * safe.
 */
#include <stdio.h>
#include <sqlite3.h>

int run_then_reset(sqlite3 *db) {
    char buf[256];
    if (!fgets(buf, sizeof buf, stdin))
        return 1;
    int rc = sqlite3_exec(db, buf, 0, 0, 0); /* Expect: here */
    sqlite3_snprintf(sizeof buf, buf, "SELECT 1");
    return rc;
}

char *run_then_replace(sqlite3 *db) {
    char line[256];
    char *sql;
    if (!fgets(line, sizeof line, stdin))
        return 0;
    sql = sqlite3_mprintf("%s", line);
    sqlite3_exec(db, sql, 0, 0, 0); /* Expect: here */
    sqlite3_free(sql);
    sql = sqlite3_mprintf("SELECT 1");
    return sql;
}
