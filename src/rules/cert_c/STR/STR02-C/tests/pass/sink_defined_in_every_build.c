/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * Every build defines its own `system`: one arm or the other of the
 * group, or the only arm the file does not prove dead. The call runs the
 * project's function, not the C library's.
 */
#include <stdio.h>

#ifdef TESTING
int system(const char *command) { return puts(command); }
#else
int system(const char *command) { return printf("%s\n", command); }
#endif

#if 0
#else
FILE *popen(const char *command, const char *mode) { (void)mode; puts(command); return 0; }
#endif

void run(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    system(buf);
    popen(buf, "r");
}
