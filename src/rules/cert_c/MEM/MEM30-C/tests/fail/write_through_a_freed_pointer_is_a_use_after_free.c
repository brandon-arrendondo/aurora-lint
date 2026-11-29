/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * Storing through a freed pointer uses it as surely as reading through it
 * does: `c->len = 1`, `*pp = NULL` and `a[0] = NULL` each write into the
 * block that was released. Only an assignment to the pointer itself
 * (`c = NULL`, `c = malloc(...)`) gives it a new value; a store into a
 * member or element of what it points at leaves it as freed as it was, so
 * the reads and frees after that store are reported too.
 */

#include <stdio.h>
#include <stdlib.h>

struct box {
    int *p;
    int len;
};

int *make(void);

void member_written(struct box *c) {
    free(c);
    c->len = 1; /* Expect: here */
}

void member_nulled_then_read(struct box *c) {
    free(c);
    c->p = NULL; /* Expect: here */
    printf("%d\n", c->len); /* Expect: here */
}

void member_given_a_call_result_then_read(struct box *c) {
    free(c);
    c->p = make(); /* Expect: here */
    printf("%d\n", c->len); /* Expect: here */
}

void member_updated_in_place(struct box *c) {
    free(c);
    c->len += 2; /* Expect: here */
}

void pointee_nulled_then_freed_again(char **pp) {
    free(pp);
    *pp = NULL; /* Expect: here */
    free(pp); /* Expect: here */
}

void element_nulled_then_freed_again(int **a) {
    free(a);
    a[0] = NULL; /* Expect: here */
    free(a); /* Expect: here */
}
