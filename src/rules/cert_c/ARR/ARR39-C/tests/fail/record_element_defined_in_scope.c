/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: FAIL - Should trigger ARR39-C violation
 * Expect: count=4
 *
 * A pointer to a struct or union whose definition is in scope steps by
 * that type's size, so adding a byte count to it scales twice: a union
 * defined at file scope, a pointer member reached through a union, and a
 * struct a block defines before using it.
 */

#include <stddef.h>

union cell {
    long l;
    double d;
};

union slot {
    int *ip;
    char *cp;
};

union cell *next_cell(union cell *c, size_t n)
{
    return c + n * sizeof(long); /* Expect: here */
}

int *int_member(union slot s, size_t n)
{
    return s.ip + n * sizeof(int); /* Expect: here */
}

int *int_member_through_pointer(union slot *s, size_t n)
{
    return s->ip + n * sizeof(int); /* Expect: here */
}

void block_scope(size_t n)
{
    struct local {
        long a;
        long b;
    };
    struct local items[4];
    struct local *p = items;
    p = p + n * sizeof(long); /* Expect: here */
    (void)p;
}
