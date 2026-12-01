/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * sqlite3_get_table runs its SQL text as sqlite3_exec does.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>

int lookup(sqlite3 *db) {
    char *name = getenv("USER");
    char sql[256];
    char **rows;
    int nrow, ncol;

    snprintf(sql, sizeof sql, "SELECT * FROM users WHERE name='%s'", name);
    return sqlite3_get_table(db, sql, &rows, &nrow, &ncol, 0); /* Expect: here */
}
