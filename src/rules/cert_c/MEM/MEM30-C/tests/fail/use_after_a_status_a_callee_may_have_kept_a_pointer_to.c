/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `p` is freed where the status is not RC_OK and used later under a test
 * that it is. A pointer to the status left the function's sight before the
 * use: a callee was handed `&rc` (or the struct holding it) and may have
 * kept it, as a registration, a context or a thread does, so any later
 * call may change `rc`; a callee returned the pointer it was handed, or
 * the function copied a pointer to the status, and a store through the
 * copy changes it; or an object-like macro assigns it. Each use may read
 * the freed block.
 */

#include <stdlib.h>

#define RC_OK 0
#define RETRY rc = retry()

struct obj {
    int a;
};

struct status {
    int rc;
};

struct ctx {
    int *rc;
};

int retry(void);
void reg(int *rc);
void hold(struct status *s);
int *keep(int *rc);
void setup(struct ctx *c, int *rc);
void run(struct ctx *c);
int spawn(void *(*fn)(void *), void *arg);
void join(void);
void *worker(void *arg);
void trigger(void);
void use(int a);

void status_registered_before_the_free(struct obj *p, int rc, int x) {
    reg(&rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_before_the_free_plain(struct obj *p, int rc) {
    reg((int *)&rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}

void holder_of_the_status_registered(struct obj *p, struct status s, int x) {
    hold(&s);
    if (s.rc != RC_OK) {
        free(p);
    }
    trigger();
    if (s.rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_pointer_returned_by_the_callee(struct obj *p, int rc, int x) {
    int *q = keep(&rc);
    if (rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_kept_in_a_context(struct obj *p, int rc, int x) {
    struct ctx c;
    setup(&c, &rc);
    if (rc != RC_OK) {
        free(p);
    }
    run(&c);
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_handed_to_a_thread(struct obj *p, int rc, int x) {
    spawn(worker, &rc);
    if (rc != RC_OK) {
        free(p);
    }
    join();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_later_in_the_loop(struct obj *p, int rc, int x) {
    while (x--) {
        if (rc != RC_OK) {
            free(p);
        }
        if (rc == RC_OK && x) {
            use(p->a); /* Expect: here */
        }
        reg(&rc);
        trigger();
    }
}

void status_pointer_copied(struct obj *p, int *rc, int x) {
    int *q = rc;
    if (*rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_set_by_an_object_like_macro(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    RETRY;
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}
