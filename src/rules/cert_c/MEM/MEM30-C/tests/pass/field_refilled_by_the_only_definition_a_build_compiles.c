/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `reset` has two definitions, and only the `#else` one can build together
 * with `finish`, which sits under `#ifndef ALT_RESET`. That definition
 * gives `b.buffer` a fresh block between the two frees. The `ALT_RESET`
 * definition, which writes nothing, is never linked with this caller, so
 * it cannot say the field keeps its freed block.
 */

#include <stdlib.h>

struct box {
    int *buffer;
};

#ifdef ALT_RESET
void reset(struct box *c) {
    (void)c;
}
#else
void reset(struct box *c) {
    c->buffer = malloc(16);
}
#endif

#ifndef ALT_RESET
void finish(void) {
    struct box b;
    b.buffer = malloc(16);
    free(b.buffer);
    reset(&b);
    free(b.buffer);
}
#endif
