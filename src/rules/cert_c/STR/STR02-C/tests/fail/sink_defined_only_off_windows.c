/*
 * Rule: STR02-C
 * Source: custom
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * The program defines its own system() only where _WIN32 is not. A
 * platform macro is no proof that the other arm is never built, so a
 * Windows build passes the line read from stdin to the C library's
 * command processor.
 */
#include <stdio.h>
#include <stdlib.h>

#ifndef _WIN32
int system(const char *command) { return puts(command); }
#endif

void run(void) {
    char line[100];
    if (!fgets(line, sizeof line, stdin)) {
        return;
    }
    system(line); /* Expect: here */
}
