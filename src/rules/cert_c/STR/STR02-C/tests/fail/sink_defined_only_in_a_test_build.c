/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=2
 *
 * A stand-in `system` defined only where TESTING is (or only where
 * TESTING or MOCK_SHELL is) leaves every other build calling the C
 * library's, so the command read from input still reaches a shell there.
 */
#include <stdio.h>
#include <stdlib.h>

#ifdef TESTING
int system(const char *command) { return puts(command); }
#endif

#if defined(TESTING)
int popen_stub(void) { return 0; }
#elif defined(MOCK_SHELL)
FILE *popen(const char *command, const char *mode) { (void)mode; puts(command); return 0; }
#endif

void run(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    system(buf); /* Expect: here */
}

void spawn(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    popen(buf, "r"); /* Expect: here */
}
