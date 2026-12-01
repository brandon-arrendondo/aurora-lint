/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a size computed in int overflows before it becomes a size_t
 * Settings: data_model=ilp32
 *
 * The sum or product is done in int, its operands' promoted type, and only
 * then converted to size_t. Whatever the width of size_t, `n + 1` overflows
 * at INT_MAX, and so does the product of two 16-bit members.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct rec {
    uint16_t w;
};

int get(void);

void copy_one_more(char *d, const char *s)
{
    int n = get();
    memcpy(d, s, n + 1); /* Expect: here */
}

void *four_each(void)
{
    int n = get();
    return malloc(n * 4); /* Expect: here */
}

void *square(struct rec *p)
{
    return malloc(p->w * p->w); /* Expect: here */
}
