/*
 * Rule: API00-C
 * Source: synthetic
 * Status: FAIL - a function returning a function pointer reads its parameter unchecked
 * Expect: count=1
 *
 * `pick`'s own parameter is `char *p`; `(double)` is the parameter list of
 * the function it returns a pointer to. `p` reaches strlen unchecked.
 */
#include <string.h>

static int whole(double d) { return (int)d; }

int (*pick(char *p))(double) /* Expect: here */
{
    if (strlen(p) > 1) {
        return whole;
    }
    return 0;
}
