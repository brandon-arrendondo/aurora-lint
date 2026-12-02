/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - rand_r draws from a seed that is never set, or set only with constants
 * Settings: posix_version=2008
 * Expect: count=5
 *
 * rand_r's state is the object its argument points to, so the seed is judged
 * by that object: a local never written before the draw, one initialized or
 * assigned a constant, and a static one (zero) all give the same sequence on
 * every run. An srand call seeds rand, not this object.
 */
#include <stdlib.h>
#include <time.h>

#define FIXED_SEED 1234u

int never_set(void)
{
    unsigned int seed;
    return rand_r(&seed); /* Expect: here */
}

int initialized_with_a_constant(void)
{
    unsigned int seed = 42;
    return rand_r(&seed); /* Expect: here */
}

int assigned_a_macro_constant(void)
{
    unsigned int seed;
    seed = FIXED_SEED;
    return rand_r(&seed); /* Expect: here */
}

int srand_does_not_seed_the_object(void)
{
    unsigned int seed;
    srand((unsigned int)time(NULL));
    return rand() + rand_r(&seed); /* Expect: here */
}

int static_seed_starts_at_zero(void)
{
    static unsigned int seed;
    return rand_r(&seed); /* Expect: here */
}
