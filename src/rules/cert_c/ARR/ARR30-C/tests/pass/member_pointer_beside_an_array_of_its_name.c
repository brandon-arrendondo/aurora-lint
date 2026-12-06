/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A pointer member is not sized by an array of the same name
 *
 * A member declared as a pointer has no dimension, even where a block of
 * the file declares a local array of the member's name, a prototype names
 * a parameter array after it, or a structure with no tag and no typedef
 * name, a type of its own, declares a member array of that name.
 */
typedef struct { float x, y, z; } vec3;
typedef struct builder {
    int count;
    vec3 *vertices;
} builder;

struct { int slots[3]; } table_of_slots;

void add(builder *b, vec3 v[3]);

float clip(builder *builders, int n)
{
    float t = 0;
    for (int k = 0; k < n; k++) {
        vec3 vertices[3] = { 0 };
        add(&builders[0], vertices);
    }
    builder *in = &builders[1];
    for (int i = 0; i < in->count; i++)
        t += in->vertices[i].x;
    t += in->vertices[5].x;
    return t;
}

/* `holder_t` comes from a header. */
int seventh_slot(holder_t *h)
{
    return h->slots[7];
}

void add_triangle(builder *b, vec3 vertices[3]);

float sum_vertices(builder *b)
{
    float t = 0;
    for (int i = 0; i < b->count; i++)
        t += b->vertices[i].x;
    return t + b->vertices[5].x;
}
