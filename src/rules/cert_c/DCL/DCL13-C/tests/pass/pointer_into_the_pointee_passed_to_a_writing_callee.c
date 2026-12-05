/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger DCL13-C violation
 *
 * A pointer into each parameter's pointee reaches a callee that may write
 * through it: an array member (which decays to a pointer into the
 * pointee), the address of an element or member, either operand of `?:`,
 * a local array or structure the parameter was stored in, or a cast of a
 * flexible array member that is then written.
 */

struct words { int a[4]; };
struct bytes { unsigned char b[8]; };
struct id { int a; };
struct args { struct id min; };
struct obj;
struct ref { int *p; };
struct flex { int n; char tail[]; };

void fill(int *);
int touch(unsigned char *);
int compare(struct id *x);
void consume(struct obj *);
void consume_all(struct obj **v, int n);
void take(struct ref *);
extern struct obj *fallback;
extern struct obj *current;

void fill_member(struct words *p)
{
    fill(p->a);
}

int touch_member(struct bytes *n)
{
    return touch(n->b);
}

void fill_second(int *a)
{
    int *p = &a[1];
    fill(p);
}

int compare_member(struct args *p)
{
    struct id *q = &p->min;
    return compare(q);
}

void consume_either(struct obj *x)
{
    consume(x ? x : fallback);
}

void consume_selected(struct obj *p)
{
    struct obj *r = current ? current : p;
    consume(r);
}

void consume_in_array(struct obj *k)
{
    struct obj *v[1];
    v[0] = k;
    consume_all(v, 1);
}

void take_in_struct(int *k)
{
    struct ref x = { k };
    take(&x);
}

void clear_tail(struct flex *s, int i)
{
    ((int *)s->tail)[i] = 0;
}
