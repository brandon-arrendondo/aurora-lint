/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - the operands' types let the argument reach the minimum
 * Settings: data_model=lp64
 * Expect: count=10
 *
 * A difference of two ints may be INT_MIN. One of two unsigned ints wraps
 * to any unsigned value, which converts to int as INT_MIN among others,
 * even where both are small: 2u - 7u is UINT_MAX - 4, not -5.
 * A long cut down to int may be any int, and a long difference passed to
 * abs converts the same way, nonnegative or not, and so does a cast to
 * int of a nonnegative long: (int)x may be INT_MIN. A difference of two shorts stays in
 * [-65535, 65535] on LP64 and passes; the int beside it does not.
 */
#include <stdlib.h>

struct channel {
    short chan;
    int freq;
};

int full_range(int x, int y)
{
    return abs(x - y) < 10; /* Expect: here */
}

int wrapped(unsigned int x, unsigned int y)
{
    return abs(x - y) < 10; /* Expect: here */
}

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

int truncated(long now, unsigned int then)
{
    return abs((int)(now - then)) > 60; /* Expect: here */
}

int narrowed(long x, long y)
{
    return abs(x - y) > 60; /* Expect: here */
}

int nonnegative(long x)
{
    if (x >= 0) {
        return abs(x); /* Expect: here */
    }
    return 0;
}

int cut_down(long x)
{
    if (x >= 0) {
        return abs((int)x); /* Expect: here */
    }
    return 0;
}

int members(const struct channel *a, const struct channel *b)
{
    return abs(a->chan - b->chan) > 12 && abs(a->freq - b->freq) > 20; /* Expect: here */
}
