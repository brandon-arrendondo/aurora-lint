/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `release` frees `c->buffer` and then hands `c` to `clear`, which sets the
 * field to NULL. The caller's field is left holding nothing, so its own
 * `free(b.buffer)` afterwards frees NULL. A helper the parameter reaches
 * after the free may clear or refill the field, so the free does not leave
 * it dangling for certain.
 */

#include <stdlib.h>

struct box {
    int *buffer;
};

void clear(struct box *c) {
    c->buffer = NULL;
}

void release(struct box *c) {
    free(c->buffer);
    clear(c);
}

void finish(void) {
    struct box b;
    b.buffer = malloc(16);
    release(&b);
    free(b.buffer);
}
