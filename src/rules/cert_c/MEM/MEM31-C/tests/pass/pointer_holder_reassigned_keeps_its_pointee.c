/*
 * Rule: MEM31-C
 * Source: custom
 * Status: PASS - Should NOT trigger MEM31-C violation
 * Description: A block stored through a file-scope pointer into the object
 * it points to stays held by that object when the pointer itself is
 * reassigned: assigning a pointer does not clear what it pointed to. The
 * list tail advances past the new node, the cursor moves on, and a table
 * moved by a resize helper keeps its contents under the new pointer.
 */
#include <stdlib.h>
#include <string.h>

struct node {
    struct node *next;
    char *data;
    int v;
};

struct ent {
    char *name;
};

static struct node *tail;
static struct node *head;
static struct ent *dyn;

struct ent *resized(struct ent *table, size_t n);

int append(int v)
{
    tail->next = malloc(sizeof *tail);
    if (!tail->next)
        return -1;
    tail = tail->next;
    tail->v = v;
    return 0;
}

int advance(const char *s)
{
    head->data = strdup(s);
    if (!head->data)
        return -1;
    head = head->next;
    return 0;
}

int grow(size_t i, size_t n)
{
    struct ent *t;
    dyn[i].name = malloc(4);
    if (!dyn[i].name)
        return -1;
    t = resized(dyn, n);
    if (!t)
        return -1;
    dyn = t;
    return 0;
}
