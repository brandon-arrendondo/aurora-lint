/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should NOT trigger MEM30-C violation
 *
 * `release_next` moves its parameter to the next node before the guarded
 * `free(c->buffer)`, so the field it frees belongs to `head->next`, not to
 * the `head` the caller passed. The caller's `free(head->buffer)` frees a
 * block nothing else has freed.
 */

#include <stdlib.h>

struct node {
    int *buffer;
    struct node *next;
};

void release_next(struct node *c) {
    c = c->next;
    if (c && c->buffer)
        free(c->buffer);
}

void finish(struct node *head) {
    release_next(head);
    free(head->buffer);
}
