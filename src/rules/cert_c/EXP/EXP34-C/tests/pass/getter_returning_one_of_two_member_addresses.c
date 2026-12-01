/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP34-C violation
 *
 * `get` returns the address of one of two members whichever way its
 * condition goes, so it never returns NULL, and the caller's dereference
 * before its test is safe.
 */
struct pair { int a; int b; };

static int *get(struct pair *t, int c) {
    return c ? &t->a : &t->b;
}

int read_one(struct pair *t) {
    int *p = get(t, 1);
    int v = *p;
    if (!p)
        return -1;
    return v;
}
