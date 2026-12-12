/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A split signature whose shared body tree-sitter recovers
 * as no definition at all
 *
 * With an assignment, a cast to void or a single call in the body's
 * `#else` arm, tree-sitter ends each signature arm with a missing `;` and
 * leaves the shared body a block at file scope: there is no definition
 * whose parameters could be asked about, so nothing is reported here,
 * the shared write through `q` or not.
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
    h(q->s);
#endif
    q->f = 1;
}
