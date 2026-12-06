/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a left shift of a value with no known upper bound, converted
 *         to a signed type, can be that type's largest value
 * Settings: data_model=iso
 *
 * Under ISO C's widths `unsigned` and `unsigned long` run to a limit no
 * implementation fixes, so `u` read by `scanf` may be anything up to it.
 * `u << 1` may then be any even value of its type, `(int)(u << 1)` may be
 * INT_MAX on an implementation that keeps it, and adding to it overflows.
 * The shift doubles an unbounded value; it does not make the value small.
 */
#include <stdio.h>
#include <stdlib.h>

int doubled_plus_one(void)
{
    unsigned u;
    if (scanf("%u", &u) != 1)
        return 0;
    return (int)(u << 1) + 1; /* Expect: here */
}

int scaled_long_plus_one(void)
{
    unsigned long ul;
    if (scanf("%lu", &ul) != 1)
        return 0;
    return (long)(ul << 1) + 1; /* Expect: here */
}

void *scaled_size(unsigned u)
{
    return malloc((int)(u << 4) + 16); /* Expect: here */
}
