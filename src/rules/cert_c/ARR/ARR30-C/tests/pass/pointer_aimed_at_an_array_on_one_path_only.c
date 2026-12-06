/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A pointer aimed at an array on one path only has no size
 *
 * Where a function points a pointer at a local array on one path and at
 * memory from elsewhere on another, the array's dimension is not the
 * pointer's on every path, so it sizes none of its subscripts.
 */
#include <stdarg.h>
#include <stdlib.h>

char *next_text(void);

int text_length(int kind, int precision, ...)
{
    char buf[70];
    char *bufpt;
    int length = 0;
    va_list ap;
    va_start(ap, precision);
    switch (kind) {
    case 1:
        bufpt = buf;
        buf[0] = 0;
        break;
    case 2:
        bufpt = va_arg(ap, char *);
        for (length = 0; length < precision && bufpt[length]; length++) {
        }
        break;
    }
    va_end(ap);
    return length;
}

int hundredth(int k)
{
    char buf[70];
    char *bufpt;
    if (k) {
        bufpt = buf;
        buf[0] = 0;
        return 0;
    }
    bufpt = next_text();
    return bufpt[100];
}

int cost(unsigned n)
{
    int stack[75];
    int *m;
    int *to_free = 0;
    int total = 0;
    if (n < 15) {
        m = stack;
    } else {
        m = to_free = malloc((n + 1) * sizeof(m[0]));
        if (!m)
            return -1;
    }
    for (unsigned x = 0; x <= n; x++)
        m[x] = (int)x;
    total = m[n];
    free(to_free);
    return total;
}
