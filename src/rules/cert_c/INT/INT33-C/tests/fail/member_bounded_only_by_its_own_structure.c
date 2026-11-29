/*
 * Rule: INT33-C
 * Source: synthetic
 * Status: FAIL - Should trigger INT33-C violation
 * Expect: count=4
 *
 * A member's range is the one its own structure's declaration gives it.
 * Each divisor below can be zero: `len` and `count` are `int`s, so `len +
 * 200` is 0 when `len` is -200. Another structure's `int8_t len`, a member
 * `header_count` whose name contains `count`, and an `int8_t len` in an
 * arm no configuration takes do not narrow them, whether the structure is
 * reached by name or through a typedef of a pointer to it.
 */
#include <stdint.h>

struct wide { int len; };
struct narrow { int8_t len; };
struct counted { int count; int8_t header_count; };
struct armed {
#if 0
    int8_t len;
#else
    int len;
#endif
};
typedef struct wide *WideP;

int by_tag(struct wide *w, int x)
{
    return x / (w->len + 200); /* Expect: here */
}

int by_typedef_pointer(WideP w, int x)
{
    return x / (w->len + 200); /* Expect: here */
}

int beside_a_longer_name(struct counted *c, int x)
{
    return x / (c->count + 200); /* Expect: here */
}

int narrow_only_in_a_dead_arm(struct armed *a, int x)
{
    return x / (a->len + 200); /* Expect: here */
}
