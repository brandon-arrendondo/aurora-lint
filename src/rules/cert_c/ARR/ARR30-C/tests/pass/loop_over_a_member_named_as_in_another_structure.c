/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A loop over a member array is judged by that member
 *
 * Two structures each have a member `slots`, of different sizes. An
 * access through an object is sized by the member of the structure the
 * object is declared with, through its typedef, also where the typedef
 * names the tag before the structure is defined, and where that definition
 * stands behind an `#if` with no `#else`. A bound that is the member's own
 * element count, written out or through a macro, proves the counter
 * within it.
 */
#define ARRAY_SIZE(x) ((int)(sizeof(x) / sizeof((x)[0])))

typedef struct entry { int v; } entry;
typedef struct pad pad;

#if defined(WITH_PADS)
struct pad {
    int id;
    entry slots[20];
};
#endif

struct pool {
    entry *table[64];
};

pad *find_pad(void);

void clear_pad(pad *g)
{
    int b;
    for (b = 0; b < 12; b++) {
        g->slots[b].v = 0;
    }
    g->slots[10].v = 1;
}

void reset_found_pad(void)
{
    pad *g = find_pad();
    int b;
    for (b = 0; b < 16; b++) {
        g->slots[b].v = 0;
    }
}

void clear_pool(struct pool *p)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(p->table); i++) {
        p->table[i] = 0;
    }
    for (i = 0; i < (int)(sizeof p->table / sizeof p->table[0]); i++) {
        p->table[i] = 0;
    }
}

typedef struct mapping {
    char name[8];
    entry slots[4];
} mapping;

int first_mapped(mapping *m)
{
    return m->slots[3].v;
}
