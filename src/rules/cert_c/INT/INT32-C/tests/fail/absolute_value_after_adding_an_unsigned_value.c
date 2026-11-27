/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a compound assignment of an unsigned value converts to int
 * Settings: data_model=lp64
 * Expect: count=1
 *
 * `x += u` is `x = x + u` (C11 6.5.16.2p3), computed in unsigned int and
 * converted back to int: a sum above INT_MAX converts to an
 * implementation-defined value, INT_MIN among them, so abs may overflow.
 */
#include <stdlib.h>

int added_unsigned(unsigned u)
{
    int x = 0;
    x += u;
    return abs(x); /* Expect: here */
}
