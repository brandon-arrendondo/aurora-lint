/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a second bound that does not keep the index below the count
 *
 * `i < 1000` beside `i < n` does not keep `i` below `n`: for an `n` under
 * 1000 the loop can still exit with `i == n`, one past an `n`-element
 * destination. Only a bound like `i < n - 1` does.
 */
#include <stddef.h>

void copy_bounded_twice(size_t n, const char *s, char *d)
{
    size_t i = 0;
    while (i < n && i < 1000 && s[i]) {
        d[i] = s[i];
        i++;
    }
    d[i] = '\0'; /* Expect: here */
}
