/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * Between the two frees of `p->buffer` each caller hands `p` to a helper
 * that only passes the value of another field on: `show` prints
 * `c->len`, and `label` hands `c->name` to `puts`. A field's value handed
 * on can be written through only below that field, so the helper leaves
 * `p->buffer` as it was, and the second free frees it again. Freeing the
 * very field the helper hands on is a double free too: `puts` may write
 * the bytes `c->name` points at, not `c->name` itself.
 */

#include <stdio.h>
#include <stdlib.h>

struct box {
    int *buffer;
    int len;
    char *name;
};

void show(struct box *c) {
    printf("%d\n", c->len);
}

void label(struct box *c) {
    puts(c->name);
}

void around_show(struct box *p) {
    free(p->buffer);
    show(p);
    free(p->buffer); /* Expect: here */
}

void around_label(struct box *p) {
    free(p->buffer);
    label(p);
    free(p->buffer); /* Expect: here */
}

void name_twice(struct box *p) {
    free(p->name);
    label(p);
    free(p->name); /* Expect: here */
}
