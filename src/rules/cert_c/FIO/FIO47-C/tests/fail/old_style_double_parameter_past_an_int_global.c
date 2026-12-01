/*
 * Rule: FIO47-C
 * Source: regression
 * Status: FAIL - `%d` is given the old-style parameter n, a double
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6): there `n` is a
 * `double`, and it hides the file-scope `int n`. Typed by the global, the
 * argument would match `%d`.
 */
#include <stdio.h>

int n;

void show(n)
double n;
{
    printf("%d\n", n);
}
