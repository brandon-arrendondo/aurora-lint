/*
 * Rule: INT10-C
 * Source: synthetic
 * Status: FAIL - a short holding the int sum of two shorts may be negative
 * Settings: data_model=lp64
 * Expect: count=1
 *
 * `a + b` is computed in int after promotion, so it never overflows; the
 * sum, up to 65534, is converted back to short, which does not hold it,
 * and the result is implementation-defined (C11 6.3.1.3p3) and may be
 * negative. The remainder below can then be negative.
 */
void last_digit(short a, short b, char *out)
{
    short s;
    if (a < 0 || b < 0)
        return;
    s = a + b;
    out[0] = '0' + s % 10; /* Expect: here */
}
