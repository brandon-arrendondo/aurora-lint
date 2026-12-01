/*
 * Rule: EXP09-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP09-C violation
 *
 * EXP09-C-EX1: an allocation for a character type, whose size is 1 by
 * definition, may give its size as a constant. The type is the one the
 * result is stored in or cast to, typedefs resolved. A size with no
 * constant factor, or with a sizeof, is not reported for any type, nor is
 * a calloc of one element.
 */

#include <stdlib.h>

typedef unsigned char byte;

struct record {
    char *name;
    int *values;
};

char *last_line;

void allocate_characters(size_t n, struct record *r)
{
    char *text = malloc(16);
    unsigned char *raw = malloc(16);
    signed char *small = (signed char *)malloc(16);
    byte *bytes = malloc(32);
    char *zeroed = calloc(n, 1);
    char *on_stack = alloca(10);
    int *counted = malloc(n);
    int *sized = calloc(10, sizeof(int));
    char *line = malloc(n + 1);
    int *one = calloc(1, n);

    last_line = malloc(64);
    r->name = malloc(64);
    text = realloc(text, 32);

    (void)on_stack;
    free(text);
    free(raw);
    free(small);
    free(bytes);
    free(zeroed);
    free(counted);
    free(sized);
    free(line);
    free(one);
}
