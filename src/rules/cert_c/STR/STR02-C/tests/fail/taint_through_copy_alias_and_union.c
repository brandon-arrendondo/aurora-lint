/*
 * Rule: STR02-C
 * Source: custom (CWE-78)
 * Status: FAIL - Should trigger STR02-C violation
 * Expect: count=3
 *
 * Input read into one object reaches the command through another: a
 * block's own copy of it, a pointer set to its address, or a union
 * member stored and loaded under another name.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

union text {
    char *first;
    char *second;
};

int through_copy(void) {
    char buf[100] = "ls ";
    char *cmd = buf;
    char *target = getenv("TARGET");

    strncat(cmd, target, sizeof buf - strlen(buf) - 1);
    {
        char *copy = cmd;
        char *cmd = copy;
        return system(cmd); /* Expect: here */
    }
}

int through_pointer(void) {
    char buf[100] = "ls ";
    char *cmd = buf;
    char **in = &cmd;
    char **out = &cmd;
    char *target = getenv("TARGET");

    {
        char *line = *in;
        strncat(line, target, sizeof buf - strlen(buf) - 1);
        *in = line;
    }
    {
        char *run = *out;
        return system(run); /* Expect: here */
    }
}

int through_union(void) {
    char buf[100] = "ls ";
    char *cmd = buf;
    union text u;
    char *target = getenv("TARGET");

    strncat(cmd, target, sizeof buf - strlen(buf) - 1);
    u.first = cmd;
    {
        char *run = u.second;
        return system(run); /* Expect: here */
    }
}
