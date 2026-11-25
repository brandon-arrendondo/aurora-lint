/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a test of INT_MIN that does not hold at the call guards nothing
 * Expect: count=6
 *
 * Each function tests for INT_MIN, but not so that the minimum is ruled
 * out where abs runs: the call is in the branch that holds it, after a
 * test whose branch falls through, after the variable is assigned again,
 * on another variable than the one tested, after a test that lets the
 * minimum through, and in a `||` whose left side was true.
 */
#include <limits.h>
#include <stdlib.h>

int next_value(void);

int in_the_minimum_branch(int x)
{
    if (x == INT_MIN)
        return abs(x); /* Expect: here */
    return 0;
}

int after_a_test_that_falls_through(int x)
{
    int r = 0;
    if (x == INT_MIN)
        r = 1;
    return r + abs(x); /* Expect: here */
}

int after_reassignment(int x)
{
    if (x == INT_MIN)
        return 0;
    x = next_value();
    return abs(x); /* Expect: here */
}

int another_variable(int x, int y)
{
    if (y == INT_MIN)
        return 0;
    return abs(x); /* Expect: here */
}

int admits_the_minimum(int x)
{
    if (x >= INT_MIN)
        return abs(x); /* Expect: here */
    return 0;
}

int when_left_is_true(int x)
{
    return x != INT_MIN || abs(x) > 2; /* Expect: here */
}
