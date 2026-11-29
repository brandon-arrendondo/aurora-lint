/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * A store is a use of the pointer it goes through only while that pointer
 * still holds the freed block. Once the pointer itself is given a new
 * value (`c = NULL; c = malloc(...)`), the members written after it belong
 * to the new block. A store into a member that was freed (`c->p = NULL`
 * after `free(c->p)`) or into the pointee of a parameter (`*pp = NULL`
 * after `free(*pp)`) writes live storage, and clearing it makes the later
 * `free(c->p)` a free of NULL.
 */

#include <stdio.h>
#include <stdlib.h>

struct box {
    int *p;
    int len;
};

int *make(void);

void reallocated_after_null(struct box *c) {
    free(c);
    c = NULL;
    c = malloc(sizeof *c);
    if (c == NULL) {
        return;
    }
    c->len = 1;
    c->p = NULL;
    printf("%d\n", c->len);
    free(c);
}

void reallocated_directly(struct box *c) {
    free(c);
    c = malloc(sizeof *c);
    if (c == NULL) {
        return;
    }
    c->p = make();
    c->len += 2;
    free(c->p);
    free(c);
}

void member_freed_then_nulled(struct box *c) {
    free(c->p);
    c->p = NULL;
    c->len = 0;
    free(c->p);
    printf("%d\n", c->len);
}

void member_freed_then_given_a_new_block(struct box *c) {
    free(c->p);
    c->p = make();
    c->p[0] = 1;
    free(c->p);
}

void pointee_freed_then_nulled(char **pp) {
    free(*pp);
    *pp = NULL;
}

void pointer_freed_then_nulled(char *p) {
    free(p);
    p = NULL;
    free(p);
}
