/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `release` copies its parameter into `alias` before it frees
 * `c->buffer`, and clears the field through the copy afterwards. The
 * caller's `b.buffer` is NULL when `release` returns, so the caller's own
 * `free(b.buffer)` frees nothing. A parameter copied anywhere in the body
 * can have its field written where the summary cannot follow, so the free
 * is not taken to leave the field dangling.
 */

#include <stdlib.h>

typedef struct {
    int *buffer;
} box_t;

void release(box_t *c) {
    box_t *alias = c;
    free(c->buffer);
    alias->buffer = NULL;
}

void finish(void) {
    box_t b;
    b.buffer = malloc(16);
    release(&b);
    free(b.buffer);
}
