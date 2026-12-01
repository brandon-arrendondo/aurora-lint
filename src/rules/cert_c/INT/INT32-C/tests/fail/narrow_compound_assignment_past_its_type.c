/*
 * Rule: INT32-C
 * Source: regression
 * Status: FAIL - a compound assignment whose result does not fit back in its narrow signed target
 * Expect: count=5
 *
 * The value of `c += 1` is the one stored in `c` (C11 6.5.16p3), which a
 * model that fixes `char`'s width keeps in `char`'s range. The question
 * this rule asks of the assignment itself is about the arithmetic before
 * that store: `c + 1` with `c` at its maximum does not fit back in `c`.
 * Each case is reported as `++c` on the same value is, under every preset.
 */
#include <stdint.h>
#include <stdio.h>

void add_at_max(void)
{
    signed char c = 127;
    c += 1; /* Expect: here */
    printf("%d\n", c);
}

void short_add_at_max(void)
{
    short s = 32767;
    s += 1; /* Expect: here */
    printf("%d\n", s);
}

void mul_past_max(void)
{
    signed char c = 100;
    c *= 2; /* Expect: here */
    printf("%d\n", c);
}

void int8_add_at_max(void)
{
    int8_t c = 127;
    c += 1; /* Expect: here */
    printf("%d\n", c);
}

void int8_sub_at_min(void)
{
    int8_t c = -128;
    c -= 1; /* Expect: here */
    printf("%d\n", c);
}
