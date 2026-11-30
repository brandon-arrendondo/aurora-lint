/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * `p` is freed only where the status is not RC_OK, and used under a test
 * that it is, with nothing in between able to change the tested status: a
 * write to an inner block's own `int rc` is a write to another variable, a
 * macro that only reads `rc` leaves it as it was, a forward `goto` is no
 * loop, and freeing one member through `rep` leaves `rep->type` alone. A
 * callee handed `&rc` in a test before the free may have kept the pointer,
 * but no call that could write through it comes between the arm's last
 * store of the status and the use.
 */

#include <stdlib.h>

#define RC_OK 0
#define LOG_RC(r) report(r)

struct obj {
    int a;
};

struct reply {
    int type;
    int *v;
};

int append(struct obj **pp, int *rc);
int insert(struct obj *p);
void report(int rc);
void work(void);
void use(int a);

void shadowing_status_written_in_the_freeing_arm(struct obj *p, int rc) {
    if (rc != RC_OK) {
        free(p);
        {
            int rc = 5;
            rc++;
            report(rc);
        }
    }
    if (rc == RC_OK) {
        use(p->a);
    }
}

void shadowing_status_written_in_the_freeing_arm_conjunct(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
        {
            int rc = 5;
            rc++;
            report(rc);
        }
    }
    if (rc == RC_OK && x) {
        use(p->a);
    }
}

void status_read_by_a_macro(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    LOG_RC(rc);
    if (rc == RC_OK && x) {
        use(p->a);
    }
}

void forward_goto_past_a_call(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    if (x) {
        goto out;
    }
    work();
out:
    if (rc == RC_OK && x) {
        use(p->a);
    }
}

void member_freed_under_the_type_beside_it(struct reply *rep) {
    if (rep->type == 1) {
        free(rep->v);
    }
    if (rep->type == 2) {
        use(rep->v[0]);
    }
}

void status_address_handed_to_a_call_before_the_free(struct obj *p, int x) {
    int rc = RC_OK;
    if (append(&p, &rc)) {
        if (insert(p)) {
            free(p);
            rc = 7;
        }
    }
    if (rc == RC_OK) {
        use(p->a);
    }
}
