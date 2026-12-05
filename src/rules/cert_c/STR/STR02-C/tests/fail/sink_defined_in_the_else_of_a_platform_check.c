/*
 * Rule: STR02-C
 * Source: custom
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * The program defines its own system() in the #else of an #ifdef _WIN32
 * whose first arm is empty. A Windows build takes the empty arm and passes
 * the line read from stdin to the C library's command processor.
 */
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#else
int system(const char *command) { return puts(command); }
#endif

void run(void) {
    char line[100];
    if (!fgets(line, sizeof line, stdin)) {
        return;
    }
    system(line); /* Expect: here */
}
