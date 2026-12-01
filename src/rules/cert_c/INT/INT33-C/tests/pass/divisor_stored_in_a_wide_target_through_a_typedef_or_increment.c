/*
 * Rule: INT33-C
 * Source: regression
 * Status: PASS - each divisor is stored in a target wide enough to hold it, so it is never zero
 *
 * The counterparts of the narrow targets: a typedef of int holds 128, a
 * uint32_t holds 65536, and `--u` from 255 stores 254. The value stored is
 * the value computed, and each divisor is proven nonzero.
 */
#include <stdint.h>

typedef int wide;

int through_a_typedef(wide c)
{
    c = 0;
    return 1000 / ((c |= 0x80) + 128);
}

int thirty_two_bits_wide(uint32_t u)
{
    u = 65535;
    return 1000 / (u += 1);
}

int by_prefix_decrement(uint8_t u)
{
    u = 255;
    return 1000 / (--u);
}
