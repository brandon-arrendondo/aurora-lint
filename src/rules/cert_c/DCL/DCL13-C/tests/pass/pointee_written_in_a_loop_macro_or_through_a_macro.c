/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - The pointee is written inside a loop macro's body, or by a
 * macro that names the parameter without taking it as an argument
 *
 * A loop macro invoked as `for_each_item(it) { ... }` parses as a function
 * definition nested in the body; the parameter it reads is still the
 * enclosing function's. A function-like macro whose replacement list names
 * `ctx` expands to code that uses the caller's `ctx`, here passing it to a
 * callee that may write through it.
 */

struct ctx { int alert; int n; };
void raise_alert(struct ctx *ctx, int type);
void notify(void *ctx);

#define PEND_ALERT(type) raise_alert(ctx, type)
#define PEND_ALERT_TWICE(type) do { PEND_ALERT(type); PEND_ALERT(type); } while (0)

void written_in_the_loop(struct ctx *ctx)
{
    for_each_item(it) {
        ctx->n = 1;
    }
}

void passed_on_in_the_loop(void *ctx)
{
    for_each_item(it) {
        notify(ctx);
    }
}

int alerted_through_a_macro(struct ctx *ctx, int bad)
{
    if (bad)
        PEND_ALERT(2);
    return ctx->n;
}

int alerted_through_a_nested_macro(struct ctx *ctx, int bad)
{
    if (bad)
        PEND_ALERT_TWICE(2);
    return ctx->n;
}
