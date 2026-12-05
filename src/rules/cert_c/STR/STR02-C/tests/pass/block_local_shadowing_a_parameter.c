/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: PASS - Should NOT trigger STR02-C violation
 *
 * A block's own `argv` is another object than the `argv` parameter it
 * hides: the command it holds is a fixed vector, not external input.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc > 1) {
        char *argv[] = {"/bin/ls", "-l", NULL};
        char cmd[64];

        snprintf(cmd, sizeof cmd, "%s %s", argv[0], argv[1]);
        return system(cmd);
    }
    return 0;
}
