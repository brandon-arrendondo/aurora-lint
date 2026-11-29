/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `CLEAR(x)` expands to `(x) = NULL`, so `CLEAR(c->buffer)` assigns the
 * field rather than reading it. `release` frees `c->buffer` and clears it
 * that way, leaving nothing dangling: calling it twice, then freeing the
 * field, frees NULL. `forget` clears the field the same way between the
 * caller's two frees, so the second one frees NULL too. The macro's
 * assignment is not a use of the freed pointer either.
 */

#include <stdlib.h>

#define CLEAR(x) ((x) = NULL)

typedef struct {
    int *buffer;
} box_t;

void release(box_t *c) {
    if (c && c->buffer)
        free(c->buffer);
    CLEAR(c->buffer);
}

void forget(box_t *c) {
    CLEAR(c->buffer);
}

void twice(void) {
    box_t b;
    b.buffer = malloc(16);
    release(&b);
    release(&b);
    free(b.buffer);
}

void around(box_t *p) {
    free(p->buffer);
    forget(p);
    free(p->buffer);
}
