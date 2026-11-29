/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `CLEAR(c->buffer)` assigns the field NULL and nothing else, but `c`
 * itself was freed: reaching `c->buffer` reads it, and so does the
 * `c->len` after it. Clearing the field does not make `c` valid again.
 */

#include <stdio.h>
#include <stdlib.h>

#define CLEAR(x) ((x) = NULL)

struct box {
    int *buffer;
    int len;
};

void reset_after_free(struct box *c) {
    free(c);
    CLEAR(c->buffer); /* Expect: here */
    printf("%d\n", c->len); /* Expect: here */
}
