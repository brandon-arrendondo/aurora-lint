/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: FAIL - sizeof of an array parameter of a function that returns a function pointer
 * Expect: count=1
 *
 * `pick` returns a pointer to a function taking `char`. Its own parameter
 * list is `(int a[8])`, inside the returned type's declarator, and `a`
 * decays to `int *` there like any array parameter.
 */
#include <stddef.h>

static int width(char c) { return c; }

int (*pick(int a[8]))(char)
{
    size_t n = sizeof(a); /* Expect: here */
    return n ? width : 0;
}
