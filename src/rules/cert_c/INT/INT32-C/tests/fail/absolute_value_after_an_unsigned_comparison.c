/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a comparison made in unsigned arithmetic bounds no int
 * Expect: count=7
 *
 * Comparing an int with an unsigned int converts the int to unsigned
 * first (C11 6.3.1.8), so INT_MIN takes part as 0x80000000u: `x >= 0u`
 * and `x > 5U` hold for it, and `x < 0u` fails for it. None of them
 * rules out the most negative value, as a test or a known-false branch,
 * through a copy, or for an expression of the variable.
 */
#include <stdlib.h>

int at_least_zero(int x)
{
    if (x >= 0u) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int above_five(int x)
{
    if (x > 5u) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int conditional(int x)
{
    return (x > 0U) ? abs(x) : 0; /* Expect: here */
}

int negated(int x)
{
    if (!(x < 0u)) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int early_exit(int x)
{
    if (x < 0u) {
        return 0;
    }
    return abs(x); /* Expect: here */
}

int copied(int x)
{
    int y = x;
    if (y > 5u) {
        return abs(y); /* Expect: here */
    }
    return 0;
}

int expression(int x)
{
    if (x >= 0u) {
        return abs(x + 0); /* Expect: here */
    }
    return 0;
}
