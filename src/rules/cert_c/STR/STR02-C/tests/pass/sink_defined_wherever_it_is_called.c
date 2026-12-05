/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * Every build that compiles each call also compiles the project's own
 * function of the sink's name, so the call runs that function, not the C
 * library's: the definition and the call share one arm, the file defines
 * the macro the definition's #ifdef tests, or the definition and the call
 * sit under the same condition.
 */
#include <stdio.h>

#ifdef USE_OWN_SHELL
int system(const char *command) { return puts(command); }

void run(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    system(buf);
}
#endif

#define OWN_POPEN 1
#ifdef OWN_POPEN
FILE *popen(const char *command, const char *mode) { (void)mode; puts(command); return 0; }
#endif

void spawn(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    popen(buf, "r");
}

#if SHELL_LEVEL > 2
int execlp(const char *file, const char *arg, ...) { (void)arg; return puts(file); }
#endif

#if SHELL_LEVEL > 2
void launch(void) {
    char buf[100];
    if (!fgets(buf, sizeof buf, stdin))
        return;
    execlp(buf, buf, (char *)0);
}
#endif
