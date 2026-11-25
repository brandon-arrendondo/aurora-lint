/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - an abs call a comparison reads is still abs of its argument
 * Expect: count=4
 *
 * Comparing abs(x) with a bound tests the absolute value after it is
 * taken, so where `x` may be INT_MIN the call is abs(INT_MIN) whatever it
 * is compared with (C11 7.22.6.1p2): in an `if`, a loop condition, an
 * index, or a `||` operand.
 */
#include <stdlib.h>

int table[16];

int under_ten(int x)
{
    if (abs(x) < 10) /* Expect: here */
        return 1;
    return 0;
}

int shrink(int x)
{
    while (abs(x) > 3) /* Expect: here */
        x /= 2;
    return x;
}

int indexed(int x)
{
    if (table[abs(x) % 16] == 0) /* Expect: here */
        return 1;
    return 0;
}

int either(long x, int y)
{
    return y == 0 || labs(x) > 4; /* Expect: here */
}
