/*
 * Rule: MEM31-C
 * Source: synthetic
 * Status: FAIL - A list a loop builds is dropped at a label that a later pass of the loop jumps to
 * Expect: count=1
 *
 * The first pass takes `goto bad` before any node exists, but a later pass
 * takes it with `head` holding the nodes the earlier passes linked, and
 * nothing under `bad:` frees them.
 */
#include <stdlib.h>

struct node {
    struct node *next;
    int v;
};

static void free_list(struct node *h)
{
    free(h);
}

int sum_values(const int *in, int n)
{
    struct node *head = NULL, *tail = NULL, *curr;
    int i;

    for (i = 0; i < n; i++) {
        if (in[i] < 0)
            goto bad;
        curr = malloc(sizeof(*curr));
        if (curr == NULL)
            return -2;
        curr->next = NULL;
        curr->v = in[i];
        if (tail == NULL)
            head = curr;
        else
            tail->next = curr;
        tail = curr;
    }
    free_list(head);
    return 0;

bad:
    return -1; /* Expect: here */
}
