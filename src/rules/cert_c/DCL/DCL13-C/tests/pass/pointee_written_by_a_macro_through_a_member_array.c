/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A macro hands the pointee's array member to a callee that
 * writes it
 *
 * `fill` takes `unsigned char *`, so `FILL(b)` writes `b->data`, which is
 * part of what `b` points to: `b` cannot point to const.
 */

struct buf { unsigned char data[16]; int n; };

void fill(unsigned char *p, int n);

#define FILL(b) fill((b)->data, (b)->n)

void filled_by_a_macro(struct buf *b)
{
    FILL(b);
}
