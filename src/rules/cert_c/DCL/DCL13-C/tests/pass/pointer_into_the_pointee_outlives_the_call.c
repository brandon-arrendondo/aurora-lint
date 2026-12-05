/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger DCL13-C violation
 *
 * A pointer to non-const into each parameter's pointee outlives the call:
 * it is returned, stored in a file-scope array, stored through another
 * parameter (directly, in a member, or as a compound literal), or its own
 * value is copied out with memcpy. Whoever holds it may write through it,
 * so the pointee cannot be const.
 */

#include <string.h>

struct record { int h; };
struct node { int v; };
struct list { struct node head; };
struct buffer { int x[2]; };
struct table { int t; };
struct slot { void *v; };
struct entry { int *p; };

static struct table *registered[4];

struct record *as_record(void *b)
{
    return (struct record *)b;
}

struct node *list_head(struct list *p)
{
    return &p->head;
}

int *first_element(struct buffer *p)
{
    return &p->x[0];
}

void register_table(struct table *p)
{
    registered[0] = p;
}

void skip_first(char *b, char **out)
{
    *out = b + 1;
}

void store_in_slot(char *b, struct slot *o)
{
    o->v = b;
}

void copy_out(void *d, void **s)
{
    memcpy(s, &d, sizeof d);
}

void store_as_literal(struct entry *o, int *k)
{
    *o = (struct entry){ .p = k };
}
