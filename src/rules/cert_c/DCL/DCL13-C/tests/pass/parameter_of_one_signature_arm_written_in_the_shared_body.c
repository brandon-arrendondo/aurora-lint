/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A parameter only one signature arm declares is written
 * in the body both arms share
 *
 * The definition's signature is split by `#ifdef A` / `#else`, and the
 * body after it is shared. The `#ifdef A` arm of the body declares a local
 * `q`; the `#else` signature declares the parameter `q`. No build has
 * both, so the shared `q->f = 1` writes through the parameter in every
 * build that has it. How tree-sitter recovers the split signature depends
 * on the statement in the body's `#else` arm: a nested call keeps the
 * shared body in a definition of the `#else` signature.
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
    q->f = 1;
}
