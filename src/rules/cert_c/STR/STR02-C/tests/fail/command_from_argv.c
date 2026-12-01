/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=2
 *
 * A `char **argv` parameter is external input like any other parameter.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>

int main(int argc, char **argv) {
    char cmd[256];
    sqlite3 *db = 0;

    if (argc < 2)
        return 1;
    snprintf(cmd, sizeof cmd, "ls %s", argv[1]);
    system(cmd); /* Expect: here */
    snprintf(cmd, sizeof cmd, "DELETE FROM t WHERE n='%s'", argv[1]);
    return sqlite3_exec(db, cmd, 0, 0, 0); /* Expect: here */
}
