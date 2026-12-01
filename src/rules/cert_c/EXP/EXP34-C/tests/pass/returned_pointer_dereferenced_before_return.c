/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP34-C violation
 *
 * Each helper dereferences the pointer it returns on every path, after its
 * last step: the loop condition reads `*s` on the final value before the
 * loop ends, and a statement reads `p->len` before the return. Had the
 * pointer been NULL, the helper would not have returned, so each caller's
 * use of the result before its test is safe.
 */
#include <stddef.h>

struct holder { const char *text; };
struct buf { size_t len; };

static const char *skip_blanks(const char *s) {
    while (*s == ' ')
        s++;
    return s;
}

static const char *held_text(const struct holder *h) {
    const char *t = h->text;
    while (*t == ' ' || *t == '\t')
        t++;
    return t;
}

static struct buf *checked(struct buf *p) {
    size_t n = p->len;
    (void)n;
    return p;
}

int first_char(const char *line, struct holder *h, struct buf *b) {
    const char *a = skip_blanks(line);
    const char *t = held_text(h);
    struct buf *c = checked(b);
    int v = a[0] + t[0] + (int)c->len;
    if (!a || !t || !c)
        return -1;
    return v;
}
