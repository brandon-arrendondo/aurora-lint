/*
 * Rule: STR02-C
 * Source: custom (CWE-89)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=7
 *
 * libpq and MySQL bind the parameters of these calls, but not the
 * statement text they run or prepare: text built from input is injected.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libpq-fe.h>
#include <mysql.h>

void run(PGconn *conn, MYSQL *my, MYSQL_STMT *stmt) {
    char *user = getenv("USER");
    char q[256];

    snprintf(q, sizeof q, "SELECT * FROM t WHERE n='%s'", user);
    PQexecParams(conn, q, 0, NULL, NULL, NULL, NULL, 0); /* Expect: here */
    PQprepare(conn, "find", q, 0, NULL); /* Expect: here */
    PQsendQuery(conn, q); /* Expect: here */
    PQsendQueryParams(conn, q, 0, NULL, NULL, NULL, NULL, 0); /* Expect: here */
    PQsendPrepare(conn, "find", q, 0, NULL); /* Expect: here */
    mysql_send_query(my, q, strlen(q)); /* Expect: here */
    mysql_stmt_prepare(stmt, q, strlen(q)); /* Expect: here */
}
