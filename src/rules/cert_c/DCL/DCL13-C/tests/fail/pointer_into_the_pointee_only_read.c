/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - Pointers into the pointee that are only read
 * Expect: count=10
 *
 * Each reported parameter's pointee is reached through a local, a member
 * or a callee, but never written, and no pointer to non-const into it
 * outlives the call. A callee whose declaration takes a pointer to const
 * writes nothing through it, and its result is not the argument; a
 * pointer member's value points elsewhere; the difference of two pointers
 * is a number; a local that holds the parameter but is never passed on
 * ends with the call. Where a function has two pointer parameters and
 * only one is written, the other is the one named.
 */

struct inner { int state; };
struct outer { struct inner conn; };
struct words { int a[4]; int *ptr; };
struct value { int t; };
struct context { struct value *key; };
struct ref { int *p; };

void *lookup(const struct value *o);
int use_context(struct context *);
int sum(const int *);
void fill(int *);
void consume_size(unsigned long n);

typedef char *text;

int read_state(struct outer *p) /* Expect: here */
{
    const struct inner *q = &p->conn;
    return q->state;
}

int read_alias(int *a) /* Expect: here */
{
    int *p = a;
    return p[1];
}

int sum_member(struct words *p) /* Expect: here */
{
    return sum(p->a);
}

void fill_pointed(struct words *p) /* Expect: here */
{
    fill(p->ptr);
}

int pick_value(struct value *k, struct value *val) /* Expect: here */
{
    struct value *m = lookup(val);
    struct context c = { k };
    return use_context(&c) + m->t;
}

void span(char *begin, char *end) /* Expect: here */
{
    consume_size((unsigned long)(end - begin));
}

int keep_locally(int *k) /* Expect: here */
{
    struct ref x = { k };
    return x.p != 0;
}

const char *find_after(char *s) /* Expect: here */
{
    return s + 1;
}

int first_char(text s) /* Expect: here */
{
    return s[0];
}
