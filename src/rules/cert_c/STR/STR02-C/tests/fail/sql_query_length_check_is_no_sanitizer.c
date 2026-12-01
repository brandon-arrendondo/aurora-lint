/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * A length check with an early exit bounds the input but leaves every
 * character an injection needs: it is no validation of the input.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

int lookup(sqlite3 *db) {
    char *name = getenv("USER");
    char sql[256];

    if (name == NULL || strlen(name) > 100)
        return 1;
    snprintf(sql, sizeof sql, "SELECT * FROM users WHERE name='%s'", name);
    return sqlite3_exec(db, sql, 0, 0, 0); /* Expect: here */
}
