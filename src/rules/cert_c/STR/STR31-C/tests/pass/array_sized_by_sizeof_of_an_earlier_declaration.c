/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - an array sized by `sizeof` of its own earlier declaration,
 *         and two arrays each sized by the other's earlier declaration
 *
 * Both are valid C: the name inside the brackets is the `extern`
 * declaration before it, whose size is known.
 */
extern char path[16];
char path[sizeof(path)];

extern char first[8];
char second[sizeof(first)];
char first[sizeof(second)];

void reset(void)
{
    path[0] = '\0';
    path[sizeof(path) - 1] = '\0';
    first[0] = '\0';
    second[0] = '\0';
}
