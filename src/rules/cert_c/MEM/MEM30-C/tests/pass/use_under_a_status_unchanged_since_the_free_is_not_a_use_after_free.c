/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * A free made only where `rc != RC_OK` (or where an arm set `rc` to
 * another constant) did not happen on a later arm tested `rc == RC_OK`, as
 * long as `rc` has not changed in between. Here it has not: a retry before
 * the free is followed by the arm's own last store of a status, a loop
 * that only reads `rc` cannot change it on its back edge, and handing a
 * plain `int` to a callee by value leaves it as it was.
 */

#include <stdlib.h>

#define RC_OK 0
#define RC_NOMEM 7

struct obj {
    int a;
};

int retry(void);
void report(int rc);
void use(int a);

void status_stored_last_in_the_freeing_arm(struct obj *p, int rc) {
    if (p->a) {
        rc = retry();
        free(p);
        rc = RC_NOMEM;
    }
    if (rc == RC_OK) {
        use(p->a);
    }
}

void loop_that_only_reads_the_status(struct obj *p, int rc, int n) {
    int i;
    if (rc != RC_OK) {
        free(p);
    }
    for (i = 0; i < n; i++) {
        if (rc == RC_OK && i) {
            use(p->a);
        }
    }
}

void status_passed_by_value(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
        report(rc);
    }
    report(rc);
    if (rc == RC_OK && x) {
        use(p->a);
    }
}
