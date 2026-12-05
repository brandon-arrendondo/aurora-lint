/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * A stand-in `system` defined only where SHELL_LEVEL is above 2 leaves
 * every build with a lower level calling the C library's, so the command
 * read from input still reaches a shell there. The condition is not one
 * of defined macros, and still decides which builds hold the stand-in.
 */
#include <stdio.h>
#include <stdlib.h>

#if SHELL_LEVEL > 2
int system(const char *command) { return puts(command); }
#endif

void run(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    system(buf); /* Expect: here */
}
