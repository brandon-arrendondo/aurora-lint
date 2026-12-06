/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member array through a type the scan cannot read is not sized
 *
 * The objects' types are typedefs a header declares, which the scan does
 * not read, so which structure each names is not known. A member of that
 * name in a structure the file declares under another name is not taken
 * for it, even where the file declares the name with one size only: the
 * header's structure may declare it as a pointer (`model->vertex`) or
 * with another size.
 */
typedef unsigned long size_t;

struct dir_entry {
    unsigned size;
};

struct dir_node {
    size_t have_entries;
    struct dir_entry dirents[8];
};

/* `dir_node_t` comes from a header. */
unsigned skip_to(dir_node_t node, unsigned off)
{
    size_t i = 0;
    while (i < node->have_entries && off >= node->dirents[i].size) {
        off -= node->dirents[i].size;
        i++;
    }
    return off;
}

/* `model_t` comes from a header, and declares `float *vertex`. */
float sum_vertices(model_t *model, unsigned count)
{
    typedef struct triangle {
        unsigned vertex[3];
    } triangle;
    float total = 0;
    unsigned j;
    for (j = 0; j < count; j++) {
        total += model->vertex[j];
    }
    return total;
}
