/*
 * Rule: INT32-C
 * Source: regression
 * Status: FAIL - a prefix increment or decrement whose result does not fit back in its narrow operand
 * Settings: data_model=lp64
 * Expect: count=5
 *
 * The value of `++c` is the one stored in `c` (C11 6.5.3.1p2), which a
 * model that fixes `char`'s width keeps in `char`'s range. The question
 * this rule asks of the increment itself is about the arithmetic before
 * that store: `c + 1` with `c` at `CHAR_MAX` does not fit back in `c`.
 * That is the narrow truncating store tests/fail/narrow_truncating_store.c
 * keeps reporting, and the prefix form is reported as the postfix one is.
 *
 * The increment is the only finding. Arithmetic on the value it stored
 * cannot overflow int, however the store converted, so `(--c) - 1` and
 * `(++s) + 128` are reported once each, for the store.
 */
#include <stdio.h>
#include <stdlib.h>

void from_input(void)
{
    char data = ' ';
    fscanf(stdin, "%c", &data);
    ++data; /* Expect: here */
    printf("%c\n", data);
}

void from_rand(void)
{
    short data = (short)rand();
    --data; /* Expect: here */
    printf("%d\n", data);
}

void at_the_maximum(void)
{
    signed char data = 127;
    ++data; /* Expect: here */
    printf("%d\n", data);
}

int difference(signed char c)
{
    return (--c) - 1; /* Expect: here */
}

int sum_after_the_maximum(signed char s)
{
    s = 127;
    return (++s) + 128; /* Expect: here */
}
