/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - a second conjunct keeps the copy one short of the array
 *
 * `w < len` alone would let `w` reach `len`, but `w < sizeof(out) - 1` is
 * also a condition of every iteration, so the loop exits with `w` at most
 * `sizeof(out) - 1`, where the terminator fits. Likewise `i < n - 1`
 * beside `i < m` for a parameter of `n` elements.
 */
#include <stddef.h>
#include <string.h>

void use(char *);

void copy_while(const char *s)
{
    char out[512];
    size_t len = strlen(s), w = 0;
    while (w < len && w < sizeof(out) - 1) {
        out[w] = s[w];
        ++w;
    }
    out[w] = '\0';
    use(out);
}

void copy_into_a_parameter(size_t n, size_t m, const char *s, char d[n])
{
    size_t i = 0;
    while (i < m && i < n - 1) {
        d[i] = s[i];
        i++;
    }
    d[i] = '\0';
}
