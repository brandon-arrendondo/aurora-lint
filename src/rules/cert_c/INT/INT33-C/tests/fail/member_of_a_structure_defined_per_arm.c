/*
 * Rule: INT33-C
 * Source: synthetic
 * Status: FAIL - Should trigger INT33-C violation
 * Expect: count=2
 *
 * Each arm of the conditional defines `struct s`, with `len` an `int8_t`
 * under A and an `int` otherwise. An access in a later `#ifdef A` block
 * reads only the A arm's member, so `g.len + 200` is never 0 there. Outside
 * that block, the `int` member is read too: under `#ifndef A` it is the
 * only one, and with no conditional around the access both are, so
 * `g.len + 200` can be 0 and the division is reported. What one access
 * reads does not carry over to another.
 */
#include <stdint.h>

#ifdef A
struct s { int8_t len; };
#else
struct s { int len; };
#endif

struct s g;

#ifdef A
int under_a(int x)
{
    return x / (g.len + 200);
}
#endif

#ifndef A
int without_a(int x)
{
    return x / (g.len + 200); /* Expect: here */
}
#endif

int in_either(int x)
{
    return x / (g.len + 200); /* Expect: here */
}
