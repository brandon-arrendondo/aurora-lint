/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - The value the parameter had on entry may still be what is
 * returned or written through
 *
 * A reassignment under a condition, one that keeps a pointer into the
 * pointee, or one a `goto` may jump past leaves the entry value reaching
 * the return. A local copied before the reassignment still points into the
 * pointee.
 */

#include <stdlib.h>

struct item { int v; };
struct list { struct item items[4]; };
int set_item(struct item *it);

char *replaced_on_one_path(char *data, int c)
{
    if (c) {
        data = (char *)malloc(1);
    }
    return data;
}

char *advanced(char *data)
{
    data = data + 1;
    return data;
}

void copied_before_replacing(char *data)
{
    char *keep = data;
    data = (char *)malloc(1);
    *keep = 0;
    free(data);
}

char *replaced_after_a_label(char *data, int c)
{
    if (c)
        goto out;
    data = (char *)malloc(1);
out:
    return data;
}

int element_of_an_array_member(struct list *p, int i)
{
    struct item *it = &(p->items[i]);
    return set_item(it);
}
