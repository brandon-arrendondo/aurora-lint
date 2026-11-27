/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a product computed in another type converts to int
 * Settings: data_model=lp64
 * Expect: count=3
 *
 * `a * 2` for a `long a` is computed in long and `a * 2u` for an
 * `unsigned a` in unsigned int, so neither overflows: the result is
 * converted to int, in an assignment or an initialization alike, and a
 * value int does not hold converts to an implementation-defined one
 * (C11 6.3.1.3p3), INT_MIN among them. Only
 * arithmetic done in int itself stops at int's bounds by overflowing.
 */
#include <stdlib.h>

int wider(long a)
{
    int x;
    if (a < 0 || a > 2147483647L)
        return 0;
    x = a * 2;
    return abs(x); /* Expect: here */
}

int unsigned_product(unsigned a)
{
    int x;
    if (a > 2147483647u)
        return 0;
    x = a * 2u;
    return abs(x); /* Expect: here */
}

int initialized_from_a_wider_product(long a)
{
    if (a < 0 || a > 2147483647L)
        return 0;
    int x = a * 2;
    return abs(x); /* Expect: here */
}
