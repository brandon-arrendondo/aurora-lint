/*
 * Rule: MEM31-C
 * Source: custom
 * Status: PASS - Should NOT trigger MEM31-C violation
 * Description: A block stored into a member of a file-scope table stays
 * held unless the entry that holds it is cleared whole on the path to the
 * return. A clear under a condition in the cleanup block does not run on
 * every jump to it; a clear after the index moved on clears another entry;
 * and a `memset` sized to one member clears only that member.
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    int id;
    char *name;
};

static struct entry tab[4];

int conditional_clear(int i, int status)
{
    tab[i].name = malloc(16);
    if (tab[i].name == NULL) {
        status = -1;
        goto out;
    }
    goto out;
out:
    if (status)
        memset(&tab[i], 0, sizeof tab[i]);
    return status;
}

int index_moved_on(int i)
{
    tab[i].name = malloc(16);
    if (tab[i].name == NULL)
        return -1;
    i++;
    memset(&tab[i], 0, sizeof(tab[i]));
    return 0;
}

int partial_clear(int i)
{
    tab[i].name = malloc(16);
    if (tab[i].name == NULL)
        return -1;
    memset(&tab[i], 0, offsetof(struct entry, name));
    return 0;
}
