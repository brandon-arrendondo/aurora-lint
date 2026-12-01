/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: FAIL - an unsigned size wraps in its own type
 * Settings: data_model=ilp32
 *
 * `n + 1` is unsigned int arithmetic: at UINT_MAX it wraps to 0 before the
 * conversion to size_t, however wide size_t is.
 */
#include <stdlib.h>

unsigned get(void);

void *one_more(void)
{
    unsigned n = get();
    return malloc(n + 1); /* Expect: here */
}
