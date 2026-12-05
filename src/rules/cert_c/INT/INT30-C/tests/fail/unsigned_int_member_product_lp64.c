/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: FAIL - a product of two 32-bit unsigned members is unsigned int
 * Settings: data_model=lp64
 *
 * `uint32_t` is `unsigned int` where int is 32 bits, which no promotion
 * widens: the product is unsigned int arithmetic and wraps at UINT_MAX
 * before the conversion to size_t. Beside the narrow members this rule
 * passes over, this one stays reported.
 */
#include <stdint.h>
#include <stdlib.h>

struct pixel {
    uint32_t w;
};

void *square(const struct pixel *p) { return malloc(p->w * p->w); } /* Expect: here */
