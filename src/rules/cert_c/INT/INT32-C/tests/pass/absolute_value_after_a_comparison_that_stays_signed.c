/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - each comparison is made in a signed type
 * Settings: data_model=lp64
 *
 * A comparison of an int with an int constant, or of a long with an
 * unsigned int constant that long holds on LP64, is made in a signed
 * type (C11 6.3.1.8), so the test bounds the variable itself.
 */
#include <stdlib.h>

int positive(int x)
{
    if (x > 0) {
        return abs(x);
    }
    return 0;
}

long long_above_unsigned(long x)
{
    if (x > 5u) {
        return labs(x);
    }
    return 0;
}

int at_least_zero_long(int x)
{
    return x >= 0L ? abs(x) : 0;
}
