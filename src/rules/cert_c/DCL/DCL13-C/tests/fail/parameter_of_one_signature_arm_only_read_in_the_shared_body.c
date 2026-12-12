/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - A parameter only one signature arm declares is only read
 * in the body both arms share
 * Expect: count=1
 *
 * The `#else` signature's `q` is read and never written through: the
 * `#ifdef A` arm's local of the same name is not the parameter, and does
 * not hide that the shared body leaves the parameter's pointee alone.
 */

struct t { int f; int s; };
struct r { struct t *q; };
int get(int v);
void h(int v);

#ifdef A
void g(struct r *p0)
#else
void g(struct t *q)
#endif
{
#ifdef A
    struct t *q = p0->q;
#else
    h(get(q->s));
#endif
    h(q->f);
}
