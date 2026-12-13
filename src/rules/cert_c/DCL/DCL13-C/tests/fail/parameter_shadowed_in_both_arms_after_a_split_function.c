/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - An unconditional definition after a function whose body
 * opening is split by `#ifdef B` / `#else`
 * Expect: count=1
 *
 * `g` is in every build, and its block's own locals `q` (one per arm)
 * shadow the parameter, which is only read. The earlier construct's
 * directives belong to `other`, not to `g`'s signature, so neither local
 * is excluded and the parameter is reported.
 */

struct t { int f; int s; };
int get(int v);
void h(int v);
void work(void);
struct t *make(void);

#ifdef B
static void other(void)
{
    work();
#else
static void other(int v)
{
    (void)v;
#endif
}

void g(struct t *q)
{
    h(get(q->s));
    {
#ifdef B
        struct t *q = make();
#else
        struct t *q = make();
#endif
        q->f = 1;
    }
}
