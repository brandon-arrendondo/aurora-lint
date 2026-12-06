/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A loop runs past the member array it indexes
 * Expect: count=3
 *
 * Two structures each have a member `slots`, of different sizes. The
 * smaller one is indexed by a counter whose bound fits only the larger,
 * and by a constant past its end; a loop bounded by the element count of
 * another member proves nothing for this one.
 */
#define ARRAY_SIZE(x) ((int)(sizeof(x) / sizeof((x)[0])))

typedef struct entry { int v; } entry;

typedef struct mapping {
    char name[8];
    entry slots[4];
} mapping;

typedef struct pad pad;
struct pad {
    int id;
    entry slots[20];
    entry spare[32];
};

void clear_mapping(mapping *m)
{
    int b;
    for (b = 0; b < 12; b++) {
        m->slots[b].v = 0; /* past 4 */
    }
    m->slots[10].v = 1; /* past 4 */
}

void clear_pad(pad *g)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(g->spare); i++) {
        g->slots[i].v = 0; /* past 20 */
    }
}
