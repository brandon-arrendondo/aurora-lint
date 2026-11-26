/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - the operands' types keep the argument off the minimum
 *
 * Both operands of `a - b` promote to int from uint8_t, so the difference
 * lies in [-255, 255] whatever int's width: never INT_MIN. The same holds
 * through a structure member, a cast that keeps the value, unary minus, and
 * a product with a constant, which stays inside every int's range.
 */
#include <stdint.h>
#include <stdlib.h>

struct channel {
    uint8_t center;
    uint8_t secondary;
};

int locals(const struct channel *c)
{
    uint8_t seg0, seg1;
    seg0 = c->center;
    seg1 = c->secondary;
    return abs(seg1 - seg0) == 8;
}

int members(const struct channel *a, const struct channel *b)
{
    return abs(a->center - b->center) > 12;
}

int parameters(uint8_t x, uint8_t y)
{
    return abs((int)x - (int)y);
}

int negated(uint8_t x)
{
    return abs(-x);
}

int product(uint8_t x, uint8_t y)
{
    return abs(x * 64 - y);
}

long widened(uint8_t x, uint8_t y)
{
    return labs((long)(x - y));
}
