/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger DCL13-C violation
 *
 * Each parameter's pointee is written through a local that points into
 * it: a copy made in the declaration or by a later assignment, through a
 * cast or a chain of copies, the address of a member or element, or the
 * parameter moved by an offset. Every local is resolved by its
 * declaration, so the write is the parameter's.
 */

struct inner { int state; };
struct outer { struct inner conn; };
struct header { int n; };
struct group { int x; };
struct holder { union { struct group items[1]; } data; };

void set_state(struct outer *p)
{
    struct inner *q = &p->conn;
    q->state = 1;
}

void clear_header(char *buf)
{
    char *p = buf;
    struct header *h = (struct header *)p;
    h->n = 0;
}

void clear_item(struct holder *h, int i)
{
    struct group *g = &h->data.items[i];
    g->x = 0;
}

void clear_word(unsigned long *words)
{
    unsigned long *p;
    p = words;
    *p = 0;
}

void clear_next_word(unsigned long *words)
{
    unsigned long *q;
    q = words + 1;
    *q = 0;
}

char *terminate_after_header(char *buf)
{
    char *s = buf + 1;
    s[0] = 0;
    return s;
}
