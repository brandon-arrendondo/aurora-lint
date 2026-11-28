/*
 * Rule: MEM31-C
 * Source: synthetic
 * Status: FAIL - A block dropped under its root name and its iterators is one leak
 * Expect: count=2
 *
 * `id` and `pos2` walk the copy `copy` holds, and nothing frees it under
 * any of the three names. It is one block, reported once at its
 * allocation and once at the return that drops it, under `copy`.
 */
#include <stdlib.h>
#include <string.h>

int first_word_id(const char *p)
{
    char *copy, *id, *pos2;

    copy = strdup(p); /* Expect: here */
    if (!copy)
        return -1;
    pos2 = id = copy;
    while (*pos2 && *pos2 != ' ')
        pos2++;
    *pos2++ = '\0';
    return atoi(id); /* Expect: here */
}
