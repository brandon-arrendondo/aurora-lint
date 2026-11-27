/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `CLEAR(x)` expands to `(x) = NULL`, so `CLEAR(c->buffer)` assigns the
 * field rather than reading it. `forget` clears `c->buffer` that way
 * between the caller's two frees, so the second one frees NULL.
 */

#include <stdlib.h>

#define CLEAR(x) ((x) = NULL)

typedef struct {
    int *buffer;
} box_t;

void forget(box_t *c) {
    CLEAR(c->buffer);
}

void around(box_t *p) {
    free(p->buffer);
    forget(p);
    free(p->buffer);
}
