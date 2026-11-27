/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `teardown` frees `b->data` and zeroes `b->len`; `grow` only adds to
 * `b->len`. Writing those other fields refills nothing, so `b.data` is
 * still the block the first `teardown(&b)` freed when the second one frees
 * it again.
 */

#include <stdlib.h>

struct buf {
    char *data;
    size_t len;
};

static void teardown(struct buf *b) {
    if (b->data)
        free(b->data);
    b->len = 0;
}

static void grow(struct buf *b) {
    b->len += 16;
}

int twice(void) {
    struct buf b;
    b.data = malloc(16);
    b.len = 16;
    teardown(&b);
    grow(&b);
    teardown(&b); /* Expect: here */
    return 0;
}
