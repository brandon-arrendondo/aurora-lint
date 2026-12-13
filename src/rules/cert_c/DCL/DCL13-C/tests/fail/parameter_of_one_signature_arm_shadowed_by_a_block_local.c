/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - A block local shadows a parameter of one signature arm
 * between the use and an excluded arm local
 * Expect: count=1
 *
 * The `#else` signature's `q` is only read. In the `if` block an
 * unconditional local `q` hides it in every build; the inner `#ifdef A`
 * local, which no build compiles with this signature, is passed over for
 * that block local, not for the parameter, so `q->f = 1` writes the block
 * local and the parameter is still reported.
 */

struct t { int f; int s; };
struct r { struct t *q; };
int get(int v);
void h(int v);
struct t *make(void);

#ifdef A
void g(struct r *p0, int x)
#else
void g(struct t *q, int x)
#endif
{
#ifdef A
    struct t *w = p0->q;
#else
    h(get(q->s));
#endif
    if (x) {
        struct t *q = make();
        {
#ifdef A
            struct t *q = w;
#endif
            q->f = 1;
        }
    }
}
