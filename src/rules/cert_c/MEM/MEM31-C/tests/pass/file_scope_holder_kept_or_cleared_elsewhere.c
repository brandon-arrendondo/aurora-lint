/*
 * Rule: MEM31-C
 * Source: custom
 * Status: PASS - Should NOT trigger MEM31-C violation
 * Description: A block stored into a member of a file-scope object stays
 * reachable through it after the return. An error path that leaves the
 * entry alone keeps the block held, and so does one that clears a different
 * member of the entry, with `memset` or by assignment: only an overwrite of
 * the member or element that holds the block drops it.
 */
#include <stdlib.h>
#include <string.h>

struct entry {
    int id;
    void *data;
};

static struct entry table[4];

int load(struct entry *e);

int holder_left_alone(int i, size_t n)
{
    int status;
    table[i].id = i;
    table[i].data = calloc(1, n);
    if (table[i].data == NULL) {
        status = -1;
        goto error;
    }
    status = load(&table[i]);
    if (status != 0) {
        goto error;
    }
    return 0;

error:
    return status;
}

int other_member_cleared_by_memset(int i, size_t n)
{
    int status;
    table[i].data = calloc(1, n);
    if (table[i].data == NULL) {
        status = -1;
        goto error;
    }
    status = load(&table[i]);
    if (status != 0) {
        goto error;
    }
    return 0;

error:
    memset(&table[i].id, 0, sizeof(table[i].id));
    return status;
}

int other_member_cleared_by_assignment(int i, size_t n)
{
    int status;
    table[i].data = calloc(1, n);
    if (table[i].data == NULL) {
        status = -1;
        goto error;
    }
    status = load(&table[i]);
    if (status != 0) {
        goto error;
    }
    return 0;

error:
    table[i].id = 0;
    return status;
}
