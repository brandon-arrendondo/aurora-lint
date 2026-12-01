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
 * the function copied a pointer to the status (as a whole, through a
 * conditional or by arithmetic), and a store through the copy changes it;
 * a macro took its address and handed it on, or handed it to a macro
 * from a header the scan does not read, which a later call or store may
 * use; an object-like macro assigns it; or an `asm` statement runs
 * code that may. Each use may read the freed block.
 */

#include <stdlib.h>

#define RC_OK 0
#define RETRY rc = retry()
#define REG(x) reg(&(x))
#define REG_BLOCK(x) do { reg(&(x)); } while (0)
#define REG_INNER(y) reg(&(y))
#define REG_OUTER(x) REG_INNER(x)
#define REGRC reg(&rc)
#define RC_POINTER int *q = &rc
#define REG_UNSEEN(x) UNSEEN_REG(x)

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

void status_registered_by_a_function_like_macro(struct obj *p, int rc, int x) {
    REG(rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_by_a_statement_macro(struct obj *p, int rc, int x) {
    REG_BLOCK(rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_through_a_nested_macro(struct obj *p, int rc, int x) {
    REG_OUTER(rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_by_an_object_like_macro(struct obj *p, int rc, int x) {
    REGRC;
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_pointer_made_by_a_macro(struct obj *p, int rc, int x) {
    RC_POINTER;
    if (rc != RC_OK) {
        free(p);
    }
    *q = 1;
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_pointer_copied_through_a_conditional(struct obj *p, int *rc, int x) {
    int *q = x ? rc : 0;
    if (*rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_pointer_copied_by_arithmetic(struct obj *p, int *rc, int x) {
    int *q = rc + 0;
    if (*rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_registered_before_an_asm_statement(struct obj *p, int rc, int x) {
    reg(&rc);
    if (rc != RC_OK) {
        free(p);
    }
    __asm__ volatile("");
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_handed_to_a_macro_the_scan_cannot_see(struct obj *p, int rc, int x) {
    REG_UNSEEN(rc);
    if (rc != RC_OK) {
        free(p);
    }
    trigger();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_pointer_copied_around_a_step(struct obj *p, int *rc, int x) {
    int *q = rc++ - 1;
    if (*rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}
