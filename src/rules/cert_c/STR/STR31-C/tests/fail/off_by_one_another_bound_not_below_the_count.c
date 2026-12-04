/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a second bound that does not keep the index below the count
 *
 * `i < 1000` beside `i < n` does not keep `i` below `n`: for an `n` under
 * 1000 the loop can still exit with `i == n`, one past an `n`-element
 * destination. Only a bound like `i < n - 1` does. Neither does one short
 * of a count that is not the destination's: `other` beside an array
 * declared with `n` elements, or `maxlen` when the count passed with the
 * pointer `d` is the `n` the loop runs to.
 */
#include <stddef.h>

void use(char *);

void copy_bounded_twice(size_t n, const char *s, char *d)
{
    size_t i = 0;
    while (i < n && i < 1000 && s[i]) {
        d[i] = s[i];
        i++;
    }
    d[i] = '\0'; /* Expect: here */
}

void copy_into_a_vla(const char *s, size_t n, size_t other)
{
    char d[n];
    size_t i;
    for (i = 0; i < n && i < other - 1 && s[i]; i++)
        d[i] = s[i];
    d[i] = '\0'; /* Expect: here */
    use(d);
}

void copy_into_a_declared_parameter(size_t n, char d[n], const char *s, size_t other)
{
    size_t i;
    for (i = 0; i < n && i < other - 1 && s[i]; i++)
        d[i] = s[i];
    d[i] = '\0'; /* Expect: here */
}

void copy_up_to_a_maximum(char *d, size_t n, const char *s, size_t maxlen)
{
    size_t i;
    for (i = 0; i < n && i < maxlen - 1 && s[i]; i++)
        d[i] = s[i];
    d[i] = '\0'; /* Expect: here */
}
