/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: FAIL - Should trigger EXP34-C violation
 *
 * `get_buffer` returns an array object on one path and NULL on the other,
 * and `as_given` returns a parameter declared as an array, which is a
 * pointer its caller may pass as NULL. Neither result is known non-null,
 * so each dereference before a test is unguarded.
 */
static char buffer[64];

static char *get_buffer(int ready) {
    if (!ready)
        return 0;
    return buffer;
}

static char *as_given(char given[]) {
    return given;
}

int use_buffer(int ready) {
    char *b = get_buffer(ready);
    b[0] = 'a'; // violation
    if (!b)
        return -1;
    return 0;
}

int use_given(char *p) {
    char *g = as_given(p);
    *g = 'a'; // violation
    if (!g)
        return -1;
    return 0;
}
