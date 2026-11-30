/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * C evaluates every argument of a call before the call. `release` frees
 * its second argument, so `ap->er` in `release(ap->er, ap)` is read while
 * `ap` is still live, and the same holds for `free_both(p->a, p)` and for
 * a macro that expands to such a call.
 */

#include <stdlib.h>

struct ap {
    void *er;
};

struct pair {
    void *a;
};

void notify(void *er);

static void release(void *er, struct ap *ap)
{
    notify(er);
    free(ap);
}

static void free_both(void *a, struct pair *p)
{
    free(a);
    free(p);
}

#define RELEASE(ap) release((ap)->er, (ap))

void done(struct ap *ap)
{
    release(ap->er, ap);
}

void done_pair(struct pair *p)
{
    free_both(p->a, p);
}

void done_macro(struct ap *ap)
{
    RELEASE(ap);
}
