/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=1
 *
 * A block's own `argv` hides the parameter only inside that block: after
 * it, `argv` is the parameter again, and external input.
 */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    char cmd[256];

    {
        char *argv[] = {"/bin/true", NULL};
        snprintf(cmd, sizeof cmd, "%s", argv[0]);
    }
    if (argc < 2)
        return 1;
    snprintf(cmd, sizeof cmd, "ls %s", argv[1]);
    return system(cmd); /* Expect: here */
}
