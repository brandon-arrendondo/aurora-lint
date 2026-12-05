/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The parameter is reassigned before what follows, an
 * element is reached through a pointer member, or a macro only reads it
 * Expect: count=6
 *
 * After `data = malloc(n);`, which runs on every path before the return,
 * `data` no longer holds what it pointed to on entry, so returning it or
 * writing through it leaves the original pointee alone. `&p->items[i]`
 * through a pointer member is memory `*p` only points to. A macro that
 * passes the caller's `ctx` to a callee declaring a pointer to const
 * writes nothing through it.
 */

#include <stdlib.h>

struct item { int v; };
struct list { struct item *items; int n; };
struct ctx { int n; };
int set_item(struct item *it);
void trace(const struct ctx *ctx, const char *msg);

#define TRACE(msg) trace(ctx, msg)

char *replaced_then_returned(char *data) /* Expect: here */
{
    data = (char *)calloc(20, 1);
    return data;
}

char *replaced_in_a_block_then_returned(char *data) /* Expect: here */
{
    {
        char *buffer = (char *)malloc(100);
        data = buffer + 8;
    }
    return data;
}

void replaced_then_written(char *data) /* Expect: here */
{
    data = (char *)malloc(1);
    if (data != NULL)
        *data = 0;
}

int element_of_a_pointer_member(struct list *p, int i) /* Expect: here */
{
    struct item *it = &(p->items[i]);
    return set_item(it);
}

int traced_through_a_macro(struct ctx *ctx) /* Expect: here */
{
    TRACE("entry");
    return ctx->n;
}

char *replaced_after_a_read(char *data, char *out) /* Expect: here */
{
    out[0] = data[0];
    data = out;
    return data;
}
