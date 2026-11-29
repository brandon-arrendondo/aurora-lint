/*
 * Rule: INT33-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger INT33-C violation
 *
 * A member declared `int8_t` is in [-128, 127], so adding 200 to it never
 * gives 0. The bound is read off the member's own structure, reached by
 * tag, through a typedef of a pointer to it, or through an enclosing
 * member, beside another structure's `int len` of the same name. An `int
 * len` in an arm no configuration takes does not widen it, and arms that
 * each declare it `int8_t` agree.
 */
#include <stdint.h>

struct wide { int len; };
struct narrow { int8_t len; };
struct outer { struct narrow inner; };
struct armed {
#if 0
    int len;
#else
    int8_t len;
#endif
};
struct agreed {
#ifdef SMALL
    int8_t len;
#else
    int8_t len;
#endif
};
typedef struct narrow *NarrowP;

int by_tag(struct narrow *n, int x)
{
    return x / (n->len + 200);
}

int by_typedef_pointer(NarrowP n, int x)
{
    return x / (n->len + 200);
}

int through_a_member(struct outer *o, int x)
{
    return x / (o->inner.len + 200);
}

int wide_only_in_a_dead_arm(struct armed *a, int x)
{
    return x / (a->len + 200);
}

int narrow_in_every_arm(struct agreed *a, int x)
{
    return x / (a->len + 200);
}
