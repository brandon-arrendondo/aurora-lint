/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - a zero stored into a byte array, or a terminator stored
 *         through a pointer, is still ARR30-C's to bound
 * Expect: count=2
 *
 * `0` into an `unsigned char` array clears a byte as often as it ends a
 * string, so only `'\0'` makes a terminator store there. Through a pointer,
 * where it points is ARR30-C's question: it follows a pointer moved after
 * its allocation, which a size read off a declaration cannot.
 */
#include <stdlib.h>

void bytes(unsigned long n)
{
    unsigned char out[8];
    out[n] = 0; /* Expect: here */
}

void through_a_pointer(unsigned long n)
{
    char *p = malloc(8);
    if (p == NULL)
        return;
    p[n] = '\0'; /* Expect: here */
    free(p);
}
