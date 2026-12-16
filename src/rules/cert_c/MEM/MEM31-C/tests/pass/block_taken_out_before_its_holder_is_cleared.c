/*
 * Rule: MEM31-C
 * Source: custom
 * Status: PASS - Should NOT trigger MEM31-C violation
 * Description: A block stored into a member of a file-scope table leaves
 * through a copy or a call before its entry is cleared: the "pop" idiom
 * copies the pointer out (or the whole entry) and then clears the slot, or
 * hands the pointer to a registry first. Clearing the entry afterwards
 * loses nothing.
 */
#include <stdlib.h>
#include <string.h>

struct entry {
    int id;
    char *data;
};

static struct entry table[4];

void registry_add(char *p);

char *take(int i)
{
    char *p;
    table[i].data = malloc(8);
    if (!table[i].data)
        return NULL;
    p = table[i].data;
    memset(&table[i], 0, sizeof table[i]);
    return p;
}

struct entry take_entry(int i)
{
    struct entry saved;
    table[i].data = malloc(8);
    if (!table[i].data)
        return table[i];
    saved = table[i];
    memset(&table[i], 0, sizeof table[i]);
    return saved;
}

int hand_off(int i)
{
    table[i].data = malloc(8);
    if (!table[i].data)
        return -1;
    registry_add(table[i].data);
    memset(&table[i], 0, sizeof table[i]);
    return 0;
}
