/*
 * Rule: EXP09-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP09-C violation
 *
 * EXP09-C-EX1: an allocation for a character type, whose size is 1 by
 * definition, may give its size as a constant. The type is the one the
 * result is stored in or cast to, typedefs resolved, read through a cast
 * to void * and either arm of a conditional; a pointer to an array of
 * characters counts too. A size with no constant factor, or with a sizeof,
 * is not reported for any type, nor is a calloc of one element or a size
 * of 0.
 */

#include <stdlib.h>

typedef unsigned char byte;

struct record {
    char *name;
    int *values;
};

char *last_line;

void allocate_characters(int c, size_t n, struct record *r)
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
    int *one_unsigned = calloc(1U, n);
    int *nothing = malloc(0);
    char (*rows)[16] = malloc(64);
    char *through_void = (void *)malloc(16);
    char *maybe;

    last_line = malloc(64);
    r->name = malloc(64);
    text = realloc(text, 32);
    maybe = c ? malloc(16) : NULL;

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
    free(one_unsigned);
    free(nothing);
    free(rows);
    free(through_void);
    free(maybe);
}
