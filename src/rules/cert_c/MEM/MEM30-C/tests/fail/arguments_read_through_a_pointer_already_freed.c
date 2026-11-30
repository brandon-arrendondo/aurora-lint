/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * The arguments of a freeing call are read before it frees, but what they
 * read is still checked: `ap->er` after `release(ap->er, ap)` reads the
 * freed `ap`, and so does an argument of a later call that reads through
 * a pointer freed by an earlier statement.
 */

#include <stdlib.h>

struct ap {
    void *er;
};

void notify(void *er);

static void release(void *er, struct ap *ap)
{
    notify(er);
    free(ap);
}

void used_after_the_call(struct ap *ap)
{
    release(ap->er, ap);
    notify(ap->er); /* Expect: here */
}

void freed_by_an_earlier_statement(struct ap *ap, struct ap *other)
{
    free(ap);
    release(ap->er, other); /* Expect: here */
}
