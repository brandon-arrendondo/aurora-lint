/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * A callee's release of a field is a second free only when the callee
 * always makes it and leaves the field dangling. Each helper here does
 * not: one clears the field after freeing it, one frees only under a flag,
 * one can return before the free. Calling any of them twice frees the
 * block once.
 */

#include <stdlib.h>

typedef struct {
    int *buffer;
    int owned;
} box_t;

void clear_box(box_t *c) {
    if (c) {
        free(c->buffer);
        c->buffer = NULL;
    }
}

void drop_if_owned(box_t *c) {
    if (c->owned)
        free(c->buffer);
}

void drop_unless_borrowed(box_t *c) {
    if (!c->owned)
        return;
    free(c->buffer);
}

void clears_twice(void) {
    box_t b;
    b.buffer = malloc(4);
    clear_box(&b);
    clear_box(&b);
}

void flagged_twice(box_t *p) {
    drop_if_owned(p);
    drop_if_owned(p);
}

void early_return_twice(box_t *p) {
    drop_unless_borrowed(p);
    drop_unless_borrowed(p);
}
