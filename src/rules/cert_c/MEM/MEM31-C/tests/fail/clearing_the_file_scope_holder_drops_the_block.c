/*
 * Rule: MEM31-C
 * Source: custom
 * Status: FAIL - Should trigger MEM31-C violation
 * Description: A block stored into a member of a file-scope object outlives
 * the return only while that member keeps it. The `error:` block clears the
 * whole table entry, with `memset` in one function and by assigning over the
 * element in the other, which drops the only pointer to the block. The jump
 * to it and its return leak the block; the success return, where the entry
 * still holds it, does not.
 * Expect: count=6
 */
#include <stdlib.h>
#include <string.h>

struct entry {
    int id;
    void *data;
};

static struct entry table[4];
static const struct entry empty_entry;

int load(struct entry *e);

int cleared_by_memset(int i, size_t n)
{
    int status;
    table[i].id = i;
    table[i].data = calloc(1, n); /* Expect: here */
    if (table[i].data == NULL) {
        status = -1;
        goto error;
    }
    status = load(&table[i]);
    if (status != 0) {
        goto error; /* Expect: here */
    }
    return 0;

error:
    memset(&table[i], 0, sizeof(table[i]));
    return status; /* Expect: here */
}

int cleared_by_assignment(int i, size_t n)
{
    int status;
    table[i].id = i;
    table[i].data = calloc(1, n); /* Expect: here */
    if (table[i].data == NULL) {
        status = -1;
        goto error;
    }
    status = load(&table[i]);
    if (status != 0) {
        goto error; /* Expect: here */
    }
    return 0;

error:
    table[i] = empty_entry;
    return status; /* Expect: here */
}
