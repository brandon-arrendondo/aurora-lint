/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a macro abs replaces the library's only where it is in force
 * Expect: count=2
 *
 * `abs` is a macro from its `#define` to its `#undef`, so the first call
 * is the macro's and the second is the library's abs of a full-range int,
 * which may be abs(INT_MIN). Defined again, the third is the macro's. The
 * file defines `labs` only where USE_OWN_LABS is set, so a build without
 * it calls the library's labs, which may be labs(LONG_MIN).
 */
#include <stdlib.h>

int my_abs(int v);
long my_labs(long v);

#define abs(v) my_abs(v)

int before_undef(int x)
{
    return abs(x);
}

#undef abs

int after_undef(int x)
{
    return abs(x); /* Expect: here */
}

#define abs(v) my_abs(v)

int defined_again(int x)
{
    return abs(x);
}

#ifdef USE_OWN_LABS
#define labs(v) my_labs(v)
#endif

long in_one_build(long x)
{
    return labs(x); /* Expect: here */
}
