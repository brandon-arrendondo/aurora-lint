/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * A prototype of a sink's name declares the library function; it does
 * not define the file's own.
 */
#include <stdio.h>

extern char *getenv(const char *name);
extern int system(const char *command);

int run(void) {
    char *target = getenv("TARGET");
    char cmd[256];

    snprintf(cmd, sizeof cmd, "make %s", target);
    return system(cmd); /* Expect: here */
}
