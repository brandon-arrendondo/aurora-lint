/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a copy loop bounded by `i < n` into `n` elements leaves
 *         `i == n` for the terminator
 * Expect: count=3
 *
 * With `i < n` the only bound on `i`, a source of `n` or more characters
 * runs the loop until `i == n`, and the terminator goes one past the end.
 * The finding is at the store. Whether the array's size is a parameter
 * (`char d[n]`, a pointer, or a local variable length array) or a
 * constant, the store is reported.
 */
#include <stddef.h>

#define CAP 16

void use(char *);

void into_a_parameter(size_t n, const char *s, char d[n])
{
    size_t i = 0;
    while (i < n && s[i]) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0; /* Expect: here */
}

void into_a_local(size_t n, const char *s)
{
    char d[n];
    size_t i = 0;
    while (i < n && s[i]) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0; /* Expect: here */
    use(d);
}

void into_a_constant_size(const char *s)
{
    char d[CAP];
    size_t i;
    for (i = 0; s[i] != '\0' && i < CAP; i++)
        d[i] = s[i];
    d[i] = '\0'; /* Expect: here */
    use(d);
}
