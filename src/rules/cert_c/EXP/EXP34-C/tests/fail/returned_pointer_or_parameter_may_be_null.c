/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: FAIL - Should trigger EXP34-C violation
 *
 * None of these results is known non-null. `skip_past` steps past what its
 * loop condition read, so its result is only what its argument is, and
 * `getenv` may return NULL; `skip_if_set` reads `*s` only when `s` is not
 * NULL,
 * `pick` returns NULL on one path, `same(NULL)` is its NULL argument, and
 * `filled` writes through its allocation only on one arm of an `if`, so
 * the other arm returns it unread, NULL or not.
 * Each dereference before a test is unguarded.
 */
#include <stddef.h>
#include <stdlib.h>

static const char *skip_past(const char *s) {
    while (*s++ == ' ')
        ;
    return s;
}

static const char *skip_if_set(const char *s) {
    if (s && *s == ' ')
        s++;
    return s;
}

static char *pick(char *s, int c) {
    if (c)
        return s;
    return NULL;
}

static float *filled(int n, int compressed) {
    float *out = malloc((size_t)n * sizeof *out);
    if (compressed)
        n = 0;
    else {
        for (int i = 0; i < n; i++)
            out[i] = 0.0f; // violation
    }
    return out;
}

static const char *same(const char *s) {
    return s;
}

int past(void) {
    const char *p = skip_past(getenv("HOME"));
    int v = p[0]; // violation
    if (!p)
        return -1;
    return v;
}

int if_set(void) {
    const char *p = skip_if_set(NULL);
    int v = p[0]; // violation
    if (!p)
        return -1;
    return v;
}

int picked(void) {
    char buf[4] = "x";
    char *p = pick(buf, 1);
    int v = p[0]; // violation
    if (!p)
        return -1;
    return v;
}

int same_null(void) {
    const char *p = same(NULL);
    int v = p[0]; // violation
    if (!p)
        return -1;
    return v;
}

float first_filled(int n) {
    float *p = filled(n, 0);
    float v = p[0]; // violation
    if (!p)
        return -1.0f;
    return v;
}
