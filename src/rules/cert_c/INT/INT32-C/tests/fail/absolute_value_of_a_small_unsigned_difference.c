/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a negative unsigned difference wraps
 * Expect: count=1
 *
 * With x below 4 and y in [5, 10], x - y is mathematically negative, but
 * the operands are unsigned, so it wraps to a value near UINT_MAX, which
 * converts to int as INT_MIN on some implementation. Whatever unsigned
 * int's width, so under every data model.
 */
#include <stdlib.h>

int wrapped_small(unsigned int x, unsigned int y)
{
    if (x < 4) {
        if (y >= 5) {
            if (y <= 10) {
                return abs(x - y); /* Expect: here */
            }
        }
    }
    return 0;
}
