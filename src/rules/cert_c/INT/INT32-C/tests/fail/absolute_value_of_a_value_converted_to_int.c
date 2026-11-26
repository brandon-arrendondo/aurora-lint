/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a value converted to int may arrive as INT_MIN
 * Expect: count=11
 *
 * An unsigned value above INT_MAX converted to int gets an
 * implementation-defined result (C11 6.3.1.3p3), INT_MIN on a modulo
 * implementation, whether the conversion is an initialization, a cast of
 * a variable, or a cast of a constant. What is known of the value before
 * the conversion bounds nothing after it, whether the conversion is an
 * initialization or an assignment, through a cast or not, and from an
 * unsigned or a wider signed type.
 */
#include <stdio.h>
#include <stdlib.h>

int scanned(void)
{
    unsigned u = 0;
    if (scanf("%u", &u) != 1) {
        return 0;
    }
    int x = u;
    return abs(x); /* Expect: here */
}

int bounded_above_int(unsigned u)
{
    if (u > 3000000000u) {
        return 0;
    }
    int x = (int)u;
    return abs(x); /* Expect: here */
}

int one_past_int(unsigned u)
{
    if (u > 2147483648u) {
        return 0;
    }
    int x = u;
    return abs(x); /* Expect: here */
}

int constant(void)
{
    return abs((int)0x80000000u); /* Expect: here */
}

#define BIG 0x80000000u
int macro_constant(void)
{
    return abs((int)BIG); /* Expect: here */
}

int long_long_constant(void)
{
    return abs((int)2147483648LL); /* Expect: here */
}

int assigned(unsigned u)
{
    int x;
    x = u;
    return abs(x); /* Expect: here */
}

int assigned_above_a_bound(int x, unsigned u)
{
    if (u > 100) {
        x = u;
        return abs(x); /* Expect: here */
    }
    return 0;
}

int cast_above_a_bound(int x, unsigned u)
{
    if (u > 100) {
        x = (int)u;
        return abs(x); /* Expect: here */
    }
    return 0;
}

int from_a_wider_signed_value(long l)
{
    if (l > 100) {
        int x = l;
        return abs(x); /* Expect: here */
    }
    return 0;
}

int cast_of_a_wider_bounded_value(long l)
{
    if (l > 100) {
        return abs((int)l); /* Expect: here */
    }
    return 0;
}
