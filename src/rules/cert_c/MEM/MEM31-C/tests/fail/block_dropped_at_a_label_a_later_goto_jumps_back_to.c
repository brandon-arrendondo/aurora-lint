/*
 * Rule: MEM31-C
 * Source: synthetic
 * Status: FAIL - A block is dropped at a label that a goto below it jumps back to
 * Expect: count=2
 *
 * The only `goto done` above the label is taken before `p` holds anything.
 * The one below it, under `work:`, is taken with `p` holding the block, and
 * `return n` under `done:` drops it. That jump is reached after the label,
 * so the label's ways in are not all known when it is read, and `p` is not
 * taken to hold nothing there.
 */
#include <stdlib.h>

int retry(int n)
{
    char *p;

    if (n > 5)
        goto done;
    p = malloc(16);
    if (p == NULL)
        return -1;
    goto work;
done:
    return n; /* Expect: here */
work:
    p[0] = 'a';
    if (n == 3)
        goto done; /* Expect: here */
    free(p);
    return 0;
}
