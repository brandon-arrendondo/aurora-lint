/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `p` is freed where the status is not RC_OK and used later under a test
 * that it is. The status may have changed in between, by a store whose
 * left side is not the bare name (`*rc = retry();`, `rc[0] = retry();`,
 * `(rc) = retry();`, `*rc += 1;`), or by something that does not name it
 * as written: a pointer taken before the free, an array handed to a
 * callee, a callee changing a global, a backward `goto`, a function-like
 * macro (directly, nested, or one whose body names `rc`). A test under an
 * inner block's own `int rc` says nothing about the outer `rc`. Each use
 * may read the freed block.
 */

#include <stdlib.h>

#define RC_OK 0
#define SETRC(r) ((r) = retry())
#define SETRC_NESTED(r) SETRC(r)
#define SETRC_BLOCK(r)                                                         \
    do {                                                                       \
        (r) = retry();                                                         \
    } while (0)
#define RETRY_RC() (rc = retry())

struct obj {
    int a;
};

struct status {
    int rc[1];
};

int grc;

int retry(void);
void refresh(int *rc);
void work(void);
void use(int a);

void store_through_the_status_pointer(struct obj *p, int *rc, int x) {
    if (*rc != RC_OK) {
        free(p);
    }
    *rc = retry();
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void store_through_the_status_pointer_plain(struct obj *p, int *rc) {
    if (*rc != RC_OK) {
        free(p);
    }
    *rc = retry();
    if (*rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}

void store_into_the_status_element(struct obj *p, int *rc, int x) {
    if (rc[0] != RC_OK) {
        free(p);
    }
    rc[0] = retry();
    if (rc[0] == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void store_into_the_parenthesized_status(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    (rc) = retry();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void compound_store_through_the_status_pointer(struct obj *p, int *rc, int x) {
    if (*rc != RC_OK) {
        free(p);
    }
    *rc += 1;
    if (*rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void store_through_a_pointer_taken_before_the_free(struct obj *p, int rc, int x) {
    int *q = &rc;
    if (rc != RC_OK) {
        free(p);
    }
    *q = retry();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_array_handed_to_a_callee(struct obj *p, int *rc, int x) {
    if (rc[0] != RC_OK) {
        free(p);
    }
    refresh(rc);
    if (rc[0] == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_member_array_handed_to_a_callee(struct obj *p, struct status s, int x) {
    if (s.rc[0] != RC_OK) {
        free(p);
    }
    refresh(s.rc);
    if (s.rc[0] == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void global_status_changed_by_a_callee(struct obj *p, int x) {
    if (grc != RC_OK) {
        free(p);
    }
    work();
    if (grc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_changed_before_a_backward_goto(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
again:
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
    rc = retry();
    if (x--) {
        goto again;
    }
}

void status_set_by_a_macro(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    SETRC(rc);
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_set_by_a_macro_plain(struct obj *p, int rc) {
    if (rc != RC_OK) {
        free(p);
    }
    SETRC(rc);
    if (rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}

void status_set_by_a_nested_macro_in_the_freeing_arm(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
        SETRC_NESTED(rc);
    }
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_set_by_a_block_macro(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    SETRC_BLOCK(rc);
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void status_set_by_a_macro_body(struct obj *p, int rc, int x) {
    if (rc != RC_OK) {
        free(p);
    }
    RETRY_RC();
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void inner_status_tested_where_it_is_out_of_scope(struct obj *p, int rc, int x) {
    {
        int rc = retry();
        if (rc != RC_OK) {
            free(p);
        }
    }
    if (rc == RC_OK && x) {
        use(p->a); /* Expect: here */
    }
}

void inner_status_tested_where_it_is_out_of_scope_plain(struct obj *p, int rc) {
    {
        int rc = retry();
        if (rc != RC_OK) {
            free(p);
        }
    }
    if (rc == RC_OK) {
        use(p->a); /* Expect: here */
    }
}
