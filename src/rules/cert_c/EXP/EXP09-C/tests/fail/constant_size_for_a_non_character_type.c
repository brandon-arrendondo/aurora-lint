/*
 * Rule: EXP09-C
 * Source: synthetic
 * Status: FAIL - Should trigger EXP09-C violation
 * Expect: count=11
 *
 * A constant factor of the allocated size, with no sizeof, for an object
 * that is not of a character type: whole sizes, a factor of a product,
 * either calloc argument (a count other than one), and every allocation
 * function, through a cast to void * and a conditional.
 */

#include <stdlib.h>

struct record {
    char *name;
    int *values;
};

void allocate_with_constant_sizes(int c, size_t n, struct record *r)
{
    int *whole = malloc(16); /* Expect: here */
    int *product = malloc(n * 4); /* Expect: here */
    int *count_first = calloc(4, n); /* Expect: here */
    int **matrix = (int **)calloc(100, 4); /* Expect: here */
    void *untyped = malloc(64); /* Expect: here */
    int *aligned = aligned_alloc(16, 64); /* Expect: here */
    int *on_stack = alloca(10); /* Expect: here */
    r->values = malloc(64); /* Expect: here */
    whole = realloc(whole, 32); /* Expect: here */
    int *through_void = (void *)malloc(16); /* Expect: here */
    int *maybe;
    maybe = c ? malloc(16) : NULL; /* Expect: here */

    (void)on_stack;
    free(whole);
    free(product);
    free(count_first);
    free(matrix);
    free(untyped);
    free(aligned);
    free(through_void);
    free(maybe);
}
