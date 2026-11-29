/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * Each macro's whole expansion is the null assignment of one argument:
 * `CLEAR(x)` is `((x) = NULL)`, `CLR2(x)` expands to `CLEAR(x)`, and
 * `SETB(q, p)` is `do { (p) = NULL; } while (0)`, leaving `q` alone. A
 * call to one as a statement of its own, on a variable or a field, leaves
 * it NULL, parens around the call or the argument included: the call does
 * not use the freed pointer, and the free after it frees NULL.
 */

#include <stdlib.h>

#define CLEAR(x) ((x) = NULL)
#define CLR2(x) CLEAR(x)
#define SETB(q, p) do { (p) = NULL; } while (0)

struct box {
    int *buffer;
};

void cleared(char *p) {
    free(p);
    CLEAR(p);
    free(p);
}

void cleared_through_another_macro(char *p) {
    free(p);
    CLR2(p);
    free(p);
}

void cleared_as_the_second_argument(char *other, char *p) {
    free(p);
    SETB(other, p);
    free(p);
}

void field_cleared(struct box *c) {
    free(c->buffer);
    CLEAR(c->buffer);
    free(c->buffer);
}

void cleared_in_parens(char *p) {
    free(p);
    (CLEAR(p));
    free(p);
}

void field_cleared_in_parens(struct box *c) {
    free(c->buffer);
    CLEAR((c->buffer));
    free(c->buffer);
}
