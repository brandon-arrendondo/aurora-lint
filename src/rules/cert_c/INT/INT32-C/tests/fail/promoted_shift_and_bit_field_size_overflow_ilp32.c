/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - int arithmetic on promoted operands that can overflow
 * Settings: data_model=ilp32
 *
 * A `uint8_t` promotes to int, so `a << 24` is `a * 2^24` in int: 255
 * shifted that far exceeds INT_MAX. An unsigned bit-field of 31 bits
 * promotes to int too (every value fits a 32-bit int), and one more than
 * its largest value does not.
 */
#include <stdint.h>
#include <stdlib.h>

struct header {
    unsigned big : 31;
};

void *top_byte(uint8_t a) { return malloc(a << 24); } /* Expect: here */

void *wide_one_more(const struct header *b) { return malloc(b->big + 1); } /* Expect: here */
