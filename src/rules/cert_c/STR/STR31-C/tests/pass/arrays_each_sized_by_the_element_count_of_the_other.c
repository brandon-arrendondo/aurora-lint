/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - two arrays each sized by the other's element count are
 *         read without looping, and both sizes are left unknown
 *
 * Neither name in the other's brackets has a declaration the scan sees
 * before it, so each size leads to the other's and back. The cycle ends
 * at its first repeat, cheaply, however many functions read the arrays.
 */
#include <string.h>

char a[sizeof b / sizeof b[0]];
char b[sizeof a / sizeof a[0]];

size_t first(void)
{
    a[0] = '\0';
    return strlen(a);
}

size_t second(void)
{
    b[0] = '\0';
    return strlen(b);
}
