/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: FAIL - the promoted type depends on a width ISO C leaves open
 * Settings: data_model=iso
 *
 * Under ISO C's widths alone, `unsigned short` and `uint16_t` may be as wide
 * as int, and then promote to unsigned int (C11 6.3.1.1p2), whose sum or
 * product wraps. The type of the operation is not known, so the reading
 * that it may be unsigned stands.
 */
#include <stdint.h>
#include <stdlib.h>

struct pixel {
    unsigned short h;
};

void *twice(const struct pixel *p) { return malloc(p->h + p->h); } /* Expect: here */

void *area(uint16_t w, uint16_t h) { return malloc(w * h); } /* Expect: here */
