/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * A macro of a sink's name in force at the call replaces the library
 * function: this `system` only reports the command it would have run.
 */
#include <stdio.h>
#include <stdlib.h>

#define system(cmd) (fprintf(stderr, "would run: %s\n", (cmd)), 0)

int run(void) {
    char *target = getenv("TARGET");
    char cmd[256];

    snprintf(cmd, sizeof cmd, "make %s", target);
    return system(cmd);
}
