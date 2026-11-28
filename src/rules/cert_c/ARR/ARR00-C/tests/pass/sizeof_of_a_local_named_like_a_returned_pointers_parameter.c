/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: PASS - the returned function pointer's parameter list is not the function's
 *
 * `pick` takes `int n` and returns a pointer to a function taking
 * `char a[8]`. That `a` names nothing in `pick`'s body, so the local array
 * `a` is a real array and `sizeof(a)` is its size.
 */
#include <stddef.h>

int (*pick(int n))(char a[8])
{
    int a[8] = {0};
    return sizeof(a) == (size_t)n ? 0 : 0;
}
