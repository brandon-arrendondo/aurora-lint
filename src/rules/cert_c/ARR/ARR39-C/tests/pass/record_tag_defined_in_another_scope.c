/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger ARR39-C violation
 *
 * A tag a block defines names a type only inside that block. Outside it the
 * same spelling declares a new, incomplete type, whose size the file does
 * not show, so a byte count added to a pointer to it is not known to scale
 * twice. So is a pointer used before its tag's definition later in the
 * file, and one declared in a block that hides an outer definition behind
 * a bodiless `struct tag;`. A union's character pointer member steps by a
 * byte.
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

struct later *before_definition(struct later *p, size_t n)
{
    return p + n * sizeof(long);
}

struct later {
    long a;
    long b;
};

struct outer {
    long a;
    long b;
};

void hidden_by_redeclaration(size_t n)
{
    struct outer;
    struct outer *p = 0;
    p = p + n * sizeof(long);
    (void)p;
}
