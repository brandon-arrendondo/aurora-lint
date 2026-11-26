/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - an unsigned comparison with a constant an int holds can bound it
 * Settings: data_model=iso
 *
 * Comparing an int with an unsigned constant converts the int, and a
 * negative value becomes one above every constant an int can hold. So
 * `x < 100u` and `x <= 100u` hold only for a value from 0 up, as does the
 * failing edge of `x >= 100u`; `x == 5u` holds only for 5. A macro that
 * expands to such a constant is the same comparison.
 */
#include <stdlib.h>

#define ULIM 100u

int below(int x)
{
    if (x < 100u) {
        return abs(x);
    }
    return 0;
}

int at_most_a_macro(int x)
{
    if (x <= ULIM) {
        return abs(x);
    }
    return 0;
}

int not_at_least(int x)
{
    if (x >= 100u) {
        return 0;
    }
    return abs(x);
}

int equal(int x)
{
    if (x == 5u) {
        return abs(x);
    }
    return 0;
}
