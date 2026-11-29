/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `p` is freed where `rc != RC_OK`, and later used under `rc == RC_OK`.
 * That test excludes the free only while `rc` still holds the value it had
 * when the free was tested. Here it does not: the freeing arm retries and
 * stores a new status (`rc = retry();`, or `rc = RC_OK;`), or something
 * after the free changes it (`rc++`, `refresh(&rc)`, a callee writing
 * through `rc` when the test reads `*rc`), or a loop carries a later
 * `rc = retry();` back to the next iteration's test. Each use may read the
 * freed block.
 */

#include <stdio.h>
#include <stdlib.h>

#define RC_OK 0

struct obj {
    int a;
};

int retry(void);
void refresh(int *rc);
void use(int a);

void retry_in_the_freeing_arm(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
        rc = retry();
    }
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void retry_in_the_freeing_arm_plain(struct obj *p, int rc) {
    if (rc != RC_OK) {
        free(p);
        rc = retry();
    }
    if (rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}

void reset_in_the_freeing_arm(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
        rc = RC_OK;
    }
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_refreshed_through_its_address(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    refresh(&rc);
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_refreshed_through_its_address_plain(struct obj *p, int rc) {
    if (rc != RC_OK) {
        free(p);
    }
    refresh(&rc);
    if (rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}

void status_incremented(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    rc++;
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_written_through_its_pointer(struct obj *p, int *rc, int x) {
    if (*rc != RC_OK) {
        free(p);
    }
    refresh(rc);
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_changed_on_the_back_edge(struct obj *p, int rc, int x) {
    while (x--) {
        if (rc != RC_OK) {
            free(p);
        }
        if (rc == RC_OK && x) {
            use(p->a); /* Expect: here */
        }
        rc = retry();
    }
}

void status_refreshed_in_the_freeing_arm(struct obj *p, int rc, int x) {
    if (rc == RC_OK) {
        free(p);
        refresh(&rc);
    }
    if (rc != RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}
