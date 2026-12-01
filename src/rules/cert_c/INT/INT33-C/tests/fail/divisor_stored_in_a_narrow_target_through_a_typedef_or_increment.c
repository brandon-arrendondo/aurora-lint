/*
 * Rule: INT33-C
 * Source: regression
 * Status: FAIL - each divisor is the value stored in a narrow target, which can be zero
 *
 * An assignment's value is the value stored in its target (C11 6.5.16p3),
 * and `++u` is `u += 1` (C11 6.5.3.1p2). `c |= 0x80` stores -128 in a
 * signed char, so `+ 128` gives 0; 65535 + 1 stored in a uint16_t is 0,
 * and so is 255 + 1 stored in a uint8_t. Read as the value computed in int
 * (128, 65536, 256), each divisor would be proven nonzero.
 */
#include <stdint.h>

typedef signed char s8;

int through_a_typedef(s8 c)
{
    c = 0;
    return 1000 / ((c |= 0x80) + 128); /* Expect: here */
}

int sixteen_bits_wide(uint16_t u)
{
    u = 65535;
    return 1000 / (u += 1); /* Expect: here */
}

int by_prefix_increment(uint8_t u)
{
    u = 255;
    return 1000 / (++u); /* Expect: here */
}
