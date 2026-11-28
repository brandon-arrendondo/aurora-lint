/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger ARR39-C violation
 *
 * A tag a block defines names a type only inside that block. Outside it the
 * same spelling declares a new, incomplete type, whose size the file does
 * not show, so a byte count added to a pointer to it is not known to scale
 * twice. A union's character pointer member steps by a byte.
 */

#include <stddef.h>

union slot {
    int *ip;
    char *cp;
};

void define_inside(void)
{
    struct hidden {
        long a;
        long b;
    } h;
    union inner {
        long l;
        double d;
    } u;
    (void)h;
    (void)u;
}

struct hidden *step_hidden(struct hidden *p, size_t n)
{
    return p + n * sizeof(long);
}

union inner *step_inner(union inner *q, size_t n)
{
    return q + n * sizeof(long);
}

char *char_member(union slot s, size_t n)
{
    return s.cp + n * sizeof(int);
}
