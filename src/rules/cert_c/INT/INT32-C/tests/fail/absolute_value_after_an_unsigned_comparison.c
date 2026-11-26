/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a comparison made in unsigned arithmetic bounds no int
 * Expect: count=12
 *
 * Comparing an int with an unsigned int converts the int to unsigned
 * first (C11 6.3.1.8), so INT_MIN takes part as 0x80000000u: `x >= 0u`
 * and `x > 5U` hold for it, and `x < 0u` fails for it. None of them
 * rules out the most negative value, as a test or a known-false branch,
 * through a copy, or for an expression of the variable. An unsigned
 * macro constant is the same unsigned operand as the literal it expands
 * to, and the edge of `x < 100u` that fails and the edge of `x != 5u`
 * that holds are both taken by every negative value. A bound past INT_MAX
 * is above what a negative value converts to, so `x <= 0xFFFFFFFFu` holds
 * for every int.
 */
#include <stdlib.h>

#define ULIM 5u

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

int above_an_unsigned_macro(int x)
{
    if (x > ULIM) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int an_unsigned_macro_below(int x)
{
    if (ULIM < x) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int not_below_an_unsigned_bound(int x)
{
    if (x < 100u) {
        return 0;
    }
    return abs(x); /* Expect: here */
}

int other_than_an_unsigned_constant(int x)
{
    if (x != 5u) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int at_most_a_bound_past_int(int x)
{
    if (x <= 0xFFFFFFFFu) {
        return abs(x); /* Expect: here */
    }
    return 0;
}
