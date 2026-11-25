/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - an abs guard bounds its operand only where abs is the library's
 * Settings: data_model=lp64
 * Expect: count=1
 *
 * While `abs` is this file's macro, `abs(data) <= 181` says what the macro
 * computes, not that `data` is within -181..181, so the square may not fit
 * in a short. After `#undef abs` the same test is the library's, bounds
 * `data`, and the square fits.
 */
#include <stdlib.h>

int my_abs(int v);

#define abs(v) my_abs(v)

void printIntLine(int);

void through_the_macro(short data)
{
    if (abs(data) <= 181)
    {
        short result = data * data; /* Expect: here */
        printIntLine(result);
    }
}

#undef abs

void through_the_library(short data)
{
    if (abs(data) <= 181)
    {
        short result = data * data;
        printIntLine(result);
    }
}
