/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP34-C violation
 *
 * `same` returns its parameter, and `after_prefix` returns it stepped, so
 * each result is null exactly when the argument is. A string literal, an
 * array and a pointer already dereferenced are not null, so neither is
 * the result, and each dereference before the test is safe.
 */
#include <stddef.h>

static const char *same(const char *s) {
    return s;
}

static const char *after_prefix(const char *s, size_t n) {
    s += n;
    return s;
}

int lengths(void) {
    char buf[8] = "abc";
    const char *a = same("abc");
    const char *b = same(buf);
    const char *c = after_prefix(buf, 1);
    int v = a[0] + b[0] + c[0];
    if (!a || !b || !c)
        return -1;
    return v;
}
