/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - Comparing a signed value with an unsigned zero does not show it is not negative
 * Settings: data_model=iso
 * Expect: count=3
 *
 * `x >= 0u` converts `x` to unsigned, where a negative value reads as a
 * large one, so the comparison is true for every `x` and bounds nothing.
 * The cast narrows and may change the sign: two findings. A macro that
 * expands to an unsigned constant is the same unsigned operand.
 */

#include <limits.h>

#define ULIM 5u

void sink(int);

void unsigned_zero(int x)
{
    unsigned char c = 0;
    if (x >= 0u && x <= UCHAR_MAX) {
        c = (unsigned char)x; /* Expect: here */
    }
    sink(c);
}

void above_an_unsigned_macro(int x)
{
    unsigned int u = 0;
    if (x > ULIM) {
        u = (unsigned int)x; /* Expect: here */
    }
    sink((int)u);
}
