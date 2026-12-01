/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: FAIL - Should trigger MEM30-C violation
 * Description: Two elements of one array hold the same allocation
 * (`parts[1] = parts[0]`), and both are freed: the second free releases
 * the block again. Unrolled, in a loop over constant bounds, from a
 * variable copied into an element, and with the copy made before the
 * first element is nulled.
 */
#include <stdlib.h>
#include <string.h>

void unrolled(const char *text) {
    char *parts[2];
    parts[0] = malloc(strlen(text) + 1);
    if (parts[0] == NULL)
        return;
    strcpy(parts[0], text);
    parts[1] = parts[0];
    free(parts[0]);
    free(parts[1]); // violation
}

void in_a_loop(const char *text) {
    char *parts[2];
    parts[0] = malloc(strlen(text) + 1);
    if (parts[0] == NULL)
        return;
    strcpy(parts[0], text);
    parts[1] = parts[0];
    for (int k = 0; k < 2; k++)
        free(parts[k]); // violation
}

void from_a_variable(size_t n) {
    char *slots[3];
    char *block = malloc(n);
    slots[0] = block;
    slots[2] = block;
    free(slots[2]);
    free(slots[0]); // violation
}

void nulled_after_the_copy(size_t n) {
    char *parts[2];
    parts[0] = malloc(n);
    parts[1] = parts[0];
    for (int k = 0; k <= 1; ++k) {
        free(parts[k]); // violation
        parts[k] = NULL;
    }
}
