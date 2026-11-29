/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * Each macro assigns its argument NULL, but not as its whole expansion.
 * `MAYBE` and `PICK` do it only when `f` is set, so the free after them
 * can free `p` again; `USE_CLR` hands `p` to `puts` before clearing it.
 * Written out by hand, each is still a use of the freed pointer, and so is
 * the macro.
 */

#include <stdio.h>
#include <stdlib.h>

int f;

#define MAYBE(x) if (f) x = NULL
#define PICK(x) (f ? (x) = NULL : 0)
#define USE_CLR(x) (puts(x), (x) = NULL)

void maybe(char *p) {
    free(p);
    MAYBE(p); /* Expect: here */
    free(p); /* Expect: here */
}

void pick(char *p) {
    free(p);
    PICK(p); /* Expect: here */
    free(p); /* Expect: here */
}

void use_then_clear(char *p) {
    free(p);
    USE_CLR(p); /* Expect: here */
}
