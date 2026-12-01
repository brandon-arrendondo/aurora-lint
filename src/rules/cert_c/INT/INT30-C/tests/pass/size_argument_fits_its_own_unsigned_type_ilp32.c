/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: PASS - an unsigned size that cannot wrap its own type
 * Settings: data_model=ilp32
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
