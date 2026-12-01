/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: PASS - an unsigned size that cannot wrap its own type
 * Settings: data_model=lp64
 *
 * A subtraction its guard orders cannot wrap either.
 */
#include <stdlib.h>

unsigned get(void);

void *one_more_bounded(void)
{
    unsigned n = get();
    if (n > 1000) {
        return 0;
    }
    return malloc(n + 1u);
}

void *difference_after_a_guard(unsigned a, unsigned b)
{
    if (a < b) {
        return 0;
    }
    return malloc(a - b);
}

void *difference_inside_a_guard(unsigned a, unsigned b)
{
    if (a > b) {
        return malloc(a - b);
    }
    return 0;
}
