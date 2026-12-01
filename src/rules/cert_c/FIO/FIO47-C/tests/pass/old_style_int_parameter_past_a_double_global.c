/*
 * Rule: FIO47-C
 * Source: regression
 * Status: PASS - `%d` is given the old-style parameter n, an int
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6): there `n` is an
 * `int`, and it hides the file-scope `double n`, so the argument matches
 * `%d`.
 */
#include <stdio.h>

double n;

void show(n)
int n;
{
    printf("%d\n", n);
}
