/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `p` is freed when `rc != RC_OK`. The then arm of `rc == RC_OK && flag`
 * excludes that, but its else arm does not: there either conjunct may
 * have failed, `rc != RC_OK` among them, so the store through `p` may
 * write freed memory. Nor does `rc != RC_OK && flag` exclude it -- that
 * arm is exactly where the free happened.
 */

#include <stdlib.h>

#define RC_OK 0

struct shm {
    int readonly;
};

void else_of_a_conjunction(struct shm *p, int rc, int flag) {
    if (rc != RC_OK) {
        free(p);
    }
    if (rc == RC_OK && flag) {
        p->readonly = 1;
    } else {
        p->readonly = 0; /* Expect: here */
    }
}

void conjunction_that_matches_the_free(struct shm *p, int rc, int flag) {
    if (rc != RC_OK) {
        free(p);
    }
    if (rc != RC_OK && flag) {
        p->readonly = 1; /* Expect: here */
    }
}
