/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - An unconditional definition after a prototype split by
 * `#ifdef B` / `#else`
 * Expect: count=1
 *
 * `g` is in every build, and its block's own locals `q` (one per arm)
 * shadow the parameter, which is only read. The split prototype before
 * `g` declares another function, and its `#ifdef B` / `#else` say nothing
 * about `g`'s signature, so neither local is excluded and the parameter is
 * reported.
 */

struct t { int f; int s; };
int get(int v);
void h(int v);
void work(void);
struct t *make(void);

#ifdef B
int mode(void)
#else
int mode(int v)
#endif
;

void g(struct t *q)
{
    h(get(q->s));
    {
#ifndef B
        struct t *q = make();
#else
        struct t *q = make();
#endif
        q->f = 1;
    }
}

#ifdef C
static void other(void)
{
    work();
#else
static void other(int v)
{
    (void)v;
#endif
}
