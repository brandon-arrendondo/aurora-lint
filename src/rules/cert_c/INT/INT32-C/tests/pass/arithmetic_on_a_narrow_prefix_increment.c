/*
 * Rule: INT32-C
 * Source: regression
 * Status: PASS - arithmetic on the value a prefix increment or decrement stores in a narrow type cannot overflow int
 * Settings: data_model=lp64
 *
 * `++c` is `c += 1` (C11 6.5.3.1p2): its value is the one stored back in
 * `c`, a value of `c`'s own type, which promotes to int before the next
 * operation. However that store converts, the result is in the type's
 * range, and no sum, difference or product of it with a small constant
 * leaves int. That range is known where the data model fixes the width
 * of `char` and `short`; under ISO C's widths alone it is not.
 */
#include <stdint.h>

int sum(unsigned char c)
{
    return ++c + 1;
}

int product(uint8_t c)
{
    return (++c) * 1000;
}

int difference(signed char c)
{
    return (--c) - 1;
}

int at_the_maximum(signed char s)
{
    s = 127;
    return (++s) + 128;
}
