/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The parameter's pointee is only read through a local
 * pointer to a pointer
 * Expect: count=3
 *
 * `*pp` reads a pointer stored in what the parameter points to; freeing
 * or writing through that pointer changes memory the pointee only points
 * to, which a pointer to const leaves free to change (const is shallow).
 * A local declared `struct rec **pp` is a pointer, not a record of this
 * call.
 */

#include <stdlib.h>

struct rec { int a; };

void release_through_a_cast(void *handle) /* Expect: here */
{
    struct rec **pp = (struct rec **)handle;
    struct rec *r = (*pp);
    free(r);
}

void write_through_a_copy(struct rec **slot) /* Expect: here */
{
    struct rec **pp = slot;
    struct rec *r = *pp;
    r->a = 1;
}

void release_after_assignment(struct rec **slot) /* Expect: here */
{
    struct rec **pp;
    pp = slot;
    free(*pp);
}
