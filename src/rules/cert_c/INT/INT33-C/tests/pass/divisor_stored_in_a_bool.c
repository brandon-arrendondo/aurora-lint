/*
 * Rule: INT33-C
 * Source: regression
 * Status: PASS - a divisor that is a nonzero value stored in a _Bool
 *
 * Converting a nonzero value to `_Bool` gives 1, and zero gives 0
 * (C11 6.3.1.2). The value of an assignment or increment is the value
 * stored in its target (C11 6.5.16p3, 6.5.3.1p2), so each of these
 * divisors is 1.
 */

int increment(void)
{
    _Bool b = 1;
    return 1000 / (++b);
}

int assign(void)
{
    _Bool b;
    return 1000 / (b = 5);
}

int add(void)
{
    _Bool b = 0;
    return 1000 / (b += 2);
}

int bitwise_or(void)
{
    _Bool b = 0;
    return 1000 / (b |= 4);
}

int decrement(void)
{
    _Bool b = 0;
    return 1000 / (--b);
}
