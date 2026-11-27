/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `release_unless_flagged` jumps past its `free(c->buffer)` when
 * `c->flag` is set, and that jump is a path on which the field keeps its
 * block. The free is not made on every call, so the caller's own
 * `free(box->buffer)` after it is not known to free the block twice: a
 * `goto` past a free skips it as an early `return` does.
 */

#include <stdlib.h>

struct box {
    int *buffer;
    int flag;
};

void release_unless_flagged(struct box *c) {
    if (c->flag)
        goto out;
    free(c->buffer);
out:;
}

void finish(struct box *box) {
    release_unless_flagged(box);
    free(box->buffer);
}
