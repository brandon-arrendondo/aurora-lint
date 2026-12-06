/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A parameter of a function type sizes no member of its name
 *
 * A parameter declared in a function type's parameter list is no object
 * of the scope the type is written in, whether the type is a
 * parenthesized prototype's, a function pointer's, or a function pointer
 * member's, so its array declarator sizes nothing, and a member pointer of
 * the same name has no dimension.
 */
typedef struct { float x, y, z; } vec3;
typedef struct builder {
    int count;
    vec3 *vertices;
} builder;

void (add_one)(builder *b, vec3 vertices[3]);
void (*add_two)(builder *, vec3 vertices[3]);
struct operations {
    void (*add)(builder *, vec3 vertices[3]);
};

float sum_x(builder *b)
{
    float t = 0;
    for (int i = 0; i < b->count; i++)
        t += b->vertices[i].x;
    return t;
}
