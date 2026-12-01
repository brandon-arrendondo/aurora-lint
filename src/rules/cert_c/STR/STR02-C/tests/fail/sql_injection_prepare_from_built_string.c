/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * A statement prepared from a string built from input is injected as
 * surely as one executed at once: only bound parameters are safe.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>

int lookup(sqlite3 *db, sqlite3_stmt **stmt) {
    char *name = getenv("USER");
    char sql[256];

    snprintf(sql, sizeof sql, "SELECT * FROM users WHERE name='%s'", name);
    return sqlite3_prepare_v2(db, sql, -1, stmt, 0); /* Expect: here */
}
