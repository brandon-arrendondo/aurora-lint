/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - calls through names that are not the library's generators
 * Settings: posix_version=2008
 *
 * A file's own function named like a generator, a local function pointer
 * and a parameter of that name are not the library function, whatever
 * state they are given.
 */
#include <stddef.h>

double drand48(void)
{
    return 0.5;
}

double through_the_file_own_function(void)
{
    return drand48();
}

long through_a_local_pointer(void)
{
    long (*lrand48)(void) = NULL;
    return lrand48 ? lrand48() : 0;
}

int through_a_parameter(int (*rand_r)(unsigned int *))
{
    unsigned int seed;
    return rand_r(&seed);
}
