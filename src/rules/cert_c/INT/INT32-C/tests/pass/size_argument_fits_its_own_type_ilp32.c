/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - sizes computed in int that provably fit it
 * Settings: data_model=ilp32
 *
 * The operands are bounded, so the sum and the products stay in an int on
 * every target the data model allows, as small as 16 bits under ISO C. An
 * unsigned short no range reaches still holds no more than its type does,
 * so adding one to it stays in an int wherever an int is wider.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct rec {
    uint8_t b;
    unsigned short len;
};

int get(void);

void copy_bounded(char *d, const char *s)
{
    int n = get();
    if (n < 0 || n > 1000) {
        return;
    }
    memcpy(d, s, n + 1);
}

void *small_square(struct rec *p)
{
    return malloc(p->b * 100);
}

void *one_more(struct rec *p)
{
    return malloc(p->len + 1);
}
