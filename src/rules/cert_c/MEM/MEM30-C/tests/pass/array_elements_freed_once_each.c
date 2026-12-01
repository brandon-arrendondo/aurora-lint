/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger MEM30-C violation
 * Description: Each element freed holds its own allocation or NULL: the
 * second element is NULL, an element is nulled after its free and before
 * it is freed again, an element is given a fresh block after the copy, or
 * a loop's elements are distinct allocations.
 */
#include <stdlib.h>
#include <string.h>

void second_is_null(const char *text) {
    char *parts[2];
    parts[0] = malloc(strlen(text) + 1);
    if (parts[0] == NULL)
        return;
    strcpy(parts[0], text);
    parts[1] = NULL;
    for (int k = 0; k < 2; k++)
        free(parts[k]);
}

void nulled_after_free(size_t n) {
    char *parts[2];
    parts[0] = malloc(n);
    parts[1] = malloc(n);
    free(parts[0]);
    parts[0] = NULL;
    free(parts[0]);
    free(parts[1]);
}

void refilled_after_the_copy(size_t n) {
    char *parts[2];
    parts[0] = malloc(n);
    parts[1] = parts[0];
    parts[0] = malloc(n);
    free(parts[0]);
    free(parts[1]);
}

void distinct_blocks(size_t n) {
    char *parts[4];
    for (int k = 0; k < 4; k++)
        parts[k] = malloc(n);
    for (int k = 0; k < 4; k++)
        free(parts[k]);
}

void each_block_freed_in_its_own_scope(size_t n) {
    {
        char *parts[2];
        parts[0] = malloc(n);
        parts[1] = parts[0];
        free(parts[1]);
    }
    {
        char *parts[2];
        parts[0] = malloc(n);
        parts[1] = malloc(n);
        free(parts[0]);
        free(parts[1]);
    }
}
