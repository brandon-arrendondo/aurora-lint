/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: FAIL - Should trigger EXP34-C violation
 *
 * Each helper dereferences the pointer it returns, yet the read proves
 * nothing about the value returned. `take` hands it to a macro that nulls
 * it; `current` returns a file-scope pointer after a call that may reset
 * it; `alias` resets it through a pointer to it; `jump` may reach the
 * return through a label past the read; `checked` reads it only in an
 * `assert`, which `NDEBUG` removes. `first_of` is called with a field,
 * which is no proof its argument is not null.
 */
#include <assert.h>
#include <stddef.h>
#include <stdlib.h>

#define SAFE_FREE(p) \
    do {             \
        free(p);     \
        (p) = NULL;  \
    } while (0)

struct node {
    int kind;
    struct node *next;
};

static struct node *cur;

static void reset(void) {
    cur = NULL;
}

static char *take(char *s) {
    char c = s[0];
    (void)c;
    SAFE_FREE(s);
    return s;
}

static struct node *current(void) {
    int k = cur->kind; // violation
    (void)k;
    reset();
    return cur;
}

static char *alias(char *s) {
    char **pp = &s;
    char c = *s;
    (void)c;
    *pp = NULL;
    return s;
}

static char *jump(char *s, int n) {
    if (n)
        goto tail;
    char c = *s;
    (void)c;
    if (n > 1) {
    tail:
        n = 0;
    }
    return s;
}

static char *checked(char *s) {
    assert(*s);
    return s;
}

static struct node *first_of(struct node *n) {
    return n;
}

void use_take(void) {
    char *p = take(getenv("HOME"));
    p[0] = 'a'; // violation
}

void use_current(void) {
    struct node *n = current();
    n->kind = 1; // violation
}

void use_alias(void) {
    char *p = alias(getenv("HOME"));
    p[0] = 'a'; // violation
}

void use_jump(int n) {
    char *p = jump(getenv("HOME"), n);
    p[0] = 'a'; // violation
}

void use_checked(void) {
    char *p = checked(getenv("HOME"));
    p[0] = 'a'; // violation
}

void use_first(struct node *list) {
    struct node *n = first_of(list->next);
    n->kind = 1; // violation
}
