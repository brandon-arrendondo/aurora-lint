/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: PASS - the arithmetic is done in int after promotion
 * Settings: data_model=ilp32
 *
 * Every operand below is of an unsigned type narrower than int, so the
 * integer promotions (C11 6.3.1.1) make each sum and product int
 * arithmetic. Int arithmetic cannot wrap as unsigned: where it can overflow
 * (a 31-bit bit-field plus one, a product of two 16-bit values), that is
 * INT32-C's finding, not this rule's.
 */
#include <stdint.h>
#include <stdlib.h>

struct pixel {
    uint8_t c;
    unsigned short h;
};

struct header {
    unsigned size : 8;
    unsigned big : 31;
};

void *square(const struct pixel *p) { return malloc(p->c * p->c); }

void *twice(const struct pixel *p) { return malloc(p->h + p->h); }

void *one_more(const struct header *b) { return malloc(b->size + 1); }

void *wide_one_more(const struct header *b) { return malloc(b->big + 1); }

void *area(uint16_t w, uint16_t h) { return malloc(w * h); }
