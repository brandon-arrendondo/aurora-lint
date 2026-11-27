/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * Between the two releases a callee gives the field a fresh block: `init`
 * assigns `c->buffer`, and `reset` writes it through a copy of its
 * parameter, which the summary cannot follow and so reads as possibly
 * refilling every field. Each release frees a different block.
 */

#include <stdlib.h>

typedef struct {
    int *buffer;
} box_t;

void init(box_t *c) {
    c->buffer = malloc(4);
}

void reset(box_t *c) {
    box_t *alias = c;
    alias->buffer = malloc(4);
}

void destroy(box_t *c) {
    if (c && c->buffer)
        free(c->buffer);
}

void cycle_directly(void) {
    box_t b;
    init(&b);
    free(b.buffer);
    init(&b);
    free(b.buffer);
}

void cycle_through_a_destructor(void) {
    box_t b;
    init(&b);
    destroy(&b);
    reset(&b);
    destroy(&b);
}

void cycle_through_a_pointer(box_t *p) {
    init(p);
    destroy(p);
    init(p);
    destroy(p);
}
