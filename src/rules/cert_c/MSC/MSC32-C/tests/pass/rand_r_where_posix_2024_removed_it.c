/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - rand_r is not a POSIX generator on a declared POSIX.1-2024
 * Settings: posix_version=2024
 *
 * POSIX.1-2024 removed rand_r, so on that edition the name is not the
 * library's generator and its seed is not judged.
 */
#include <stdlib.h>

int rand_r(unsigned int *state);

int never_set(void)
{
    unsigned int seed;
    return rand_r(&seed);
}
