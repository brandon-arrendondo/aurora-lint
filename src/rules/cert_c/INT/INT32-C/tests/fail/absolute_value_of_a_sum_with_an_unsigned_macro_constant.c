/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - an unsigned sum converted to int may arrive as INT_MIN
 * Settings: data_model=lp64
 * Expect: count=1
 *
 * `HDR_SIZE` expands to `10u`, so `a + HDR_SIZE` is computed in unsigned
 * int and never overflows. Past `a < 0` the sum runs up to INT_MAX + 10,
 * which int does not hold, and converting it gives an implementation-
 * defined value (C11 6.3.1.3p3), INT_MIN among them. With an int constant
 * the sum is computed in int and stays non-negative.
 */
#include <stdlib.h>

#define HDR_SIZE 10u
#define INT_HDR_SIZE 10

int by_unsigned_macro(int a)
{
    int x;
    if (a < 0)
        return 0;
    x = a + HDR_SIZE;
    return abs(x); /* Expect: here */
}

int by_int_macro(int a)
{
    int x;
    if (a < 0)
        return 0;
    x = a + INT_HDR_SIZE;
    return abs(x);
}
