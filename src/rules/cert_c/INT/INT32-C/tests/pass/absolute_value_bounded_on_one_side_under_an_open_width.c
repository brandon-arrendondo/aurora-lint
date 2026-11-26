/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - a lower bound above the minimum guards abs whatever the widths
 * Settings: data_model=iso
 *
 * Where the data model leaves the width of int open, a bound on one side
 * still rules out INT_MIN: the other end is the type's own limit, which
 * the value cannot pass. The bound may be a macro, an enumerator, another
 * signed variable whose type keeps it above the minimum, or reach the call
 * through an expression that keeps its value or a copy of the same type.
 * A comparison made after a conversion bounds the converted value.
 */
#include <stdint.h>
#include <stdlib.h>

#define LIM 100

enum { E_LO = -5 };
enum floor { FLOOR = 7 };

int above_a_macro(int x)
{
    if (x > LIM) {
        return abs(x);
    }
    return 0;
}

int above_an_enumerator(int x)
{
    if (x > E_LO) {
        return abs(x);
    }
    return 0;
}

int above_a_named_enumeration_constant(int x)
{
    if (x >= FLOOR) {
        return abs(x);
    }
    return 0;
}

int above_a_literal_plus_zero(int x)
{
    if (x > 100) {
        return abs(x + 0);
    }
    return 0;
}

int above_a_macro_plus_zero(int x)
{
    if (x > LIM) {
        return abs(x + 0);
    }
    return 0;
}

int above_a_narrow_variable(int x, int8_t m)
{
    if (x > m) {
        return abs(x);
    }
    return 0;
}

int above_a_bound_on_a_copy(int y)
{
    if (y > 100) {
        int x = y;
        return abs(x);
    }
    return 0;
}

int converted_then_compared(int x, unsigned u)
{
    x = u;
    if (x > LIM) {
        return abs(x);
    }
    return 0;
}

int conditional_on_an_enumerator(int x)
{
    return (x > E_LO) ? abs(x) : 0;
}

int conjunct_on_an_enumerator(int x)
{
    return x > E_LO && abs(x) < 10;
}

int conditional_on_a_macro(int x)
{
    return (x > LIM) ? abs(x) : 0;
}
