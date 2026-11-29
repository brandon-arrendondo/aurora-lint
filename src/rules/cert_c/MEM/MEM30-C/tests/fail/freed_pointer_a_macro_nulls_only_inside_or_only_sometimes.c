/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `CLEAR(x)` expands to `((x) = NULL)` and nothing else, yet none of these
 * calls leaves the freed pointer NULL. `CLEAR(*pp)`, `CLEAR(a[0])` and
 * `CLEAR(c->arr[1])` write into the block that was freed, reading the
 * pointer to reach it, and leave the pointer itself as it was: the free
 * after them frees it again. Under `c && CLEAR(p)` and `c ? CLEAR(p) : 0`
 * the assignment happens only when `c` is set.
 */

#include <stdlib.h>

#define CLEAR(x) ((x) = NULL)

struct box {
    int *arr;
};

void through_the_pointer(char **pp) {
    free(pp);
    CLEAR(*pp); /* Expect: here */
    free(pp); /* Expect: here */
}

void an_element(char **a) {
    free(a);
    CLEAR(a[0]); /* Expect: here */
    free(a); /* Expect: here */
}

void an_element_of_a_field(struct box *c) {
    free(c->arr);
    CLEAR(c->arr[1]); /* Expect: here */
    free(c->arr); /* Expect: here */
}

void only_when_set(char *p, int c) {
    free(p);
    c && CLEAR(p); /* Expect: here */
    free(p); /* Expect: here */
}

void only_on_one_arm(char *p, int c) {
    free(p);
    c ? CLEAR(p) : 0; /* Expect: here */
    free(p); /* Expect: here */
}
