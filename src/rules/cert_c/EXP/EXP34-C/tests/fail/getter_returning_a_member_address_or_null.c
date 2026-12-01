/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: FAIL - Should trigger EXP34-C violation
 *
 * `maybe` returns a member's address on one arm of its conditional and
 * NULL on the other, so the caller's dereference before its test is
 * unguarded.
 */
struct pair { int a; int b; };

static int *maybe(struct pair *t, int c) {
    return c ? &t->a : 0;
}

int read_one(struct pair *t) {
    int *p = maybe(t, 1);
    int v = *p; // violation
    if (!p)
        return -1;
    return v;
}
