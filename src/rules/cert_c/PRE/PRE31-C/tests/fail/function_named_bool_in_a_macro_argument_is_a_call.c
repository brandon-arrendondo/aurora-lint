/*
 * Rule: PRE31-C
 * Source: testcases
 * Status: FAIL - Should trigger PRE31-C violation
 *
 * Before C23, and without <stdbool.h>, `bool` is an ordinary identifier, so
 * a program may define a function of that name. Here it increments a
 * counter, and TWICE evaluates the call twice.
 */

int counter;

int bool(int x)
{
    counter++;
    return x;
}

#define TWICE(x) ((x) + (x))
#define B(x) bool(x)

int doubled(int y)
{
    return TWICE(B(y));
}
