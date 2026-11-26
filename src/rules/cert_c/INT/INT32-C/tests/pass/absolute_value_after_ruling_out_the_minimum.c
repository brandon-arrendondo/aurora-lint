/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - every abs runs where its argument cannot be the minimum
 *
 * Each call is reached only where a test has excluded the parameter
 * type's most negative value: a `&&` conjunct before it (against
 * INT_MIN or a negative constant), an early return,
 * the other branch of a `?:`, an enclosing test, a negated test, a range
 * test with constants every implementation's int holds, labs and llabs
 * against their own minima, and a value range that stops above the
 * minimum with no test at all. Under every data model, since
 * INT_MIN, LONG_MIN and LLONG_MIN are the minima whatever their values.
 */
#include <limits.h>
#include <stdlib.h>

int conjunct(int x)
{
    return x != INT_MIN && abs(x) < 10;
}

int conjunct_on_a_negative_constant(int x)
{
    return x > -100 && abs(x) < 10;
}

int conjunct_on_a_negated_constant(int x)
{
    return x >= -(100) && abs(x) < 10;
}

int early_return(int x)
{
    if (x == INT_MIN)
        return 0;
    return abs(x);
}

int other_branch(int x)
{
    return x == INT_MIN ? 0 : abs(x);
}

int enclosing(int x)
{
    if (x > INT_MIN)
        return abs(x);
    return 0;
}

int negated(int x)
{
    if (!(x == INT_MIN))
        return abs(x);
    return 0;
}

int in_range(int x)
{
    if (x < -100 || x > 100)
        return 0;
    return abs(x);
}

long long_minimum(long x)
{
    if (x == LONG_MIN)
        return 0;
    return labs(x);
}

long long long_long_minimum(long long x)
{
    return LLONG_MIN < x ? llabs(x) : 0;
}

int remainder_range(int v)
{
    int x = v % 100;
    return abs(x);
}
