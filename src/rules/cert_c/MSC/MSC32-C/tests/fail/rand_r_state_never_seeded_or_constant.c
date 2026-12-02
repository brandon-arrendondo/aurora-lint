/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - rand_r draws from a seed that is never set, or set only with constants
 * Settings: posix_version=2008
 * Expect: count=10
 *
 * rand_r's state is the object its argument points to, so the seed is judged
 * by what that object may hold where the draw runs: a local never written,
 * one initialized or last assigned a constant on some path, and a static one
 * (zero) all give the same sequence on every run. Every preprocessor arm is
 * a path. A pointer is judged by the object whose address it holds. An
 * srand call seeds rand, not this object.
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

int constant_assigned_last(void)
{
    unsigned int seed;
    seed = (unsigned int)time(NULL);
    seed = 42;
    return rand_r(&seed); /* Expect: here */
}

int constant_in_one_configuration(void)
{
    unsigned int seed;
#ifdef SEED_FROM_CLOCK
    seed = (unsigned int)time(NULL);
#else
    seed = 1;
#endif
    return rand_r(&seed); /* Expect: here */
}

int set_on_one_path_only(int fresh)
{
    unsigned int seed;
    if (fresh) {
        seed = (unsigned int)time(NULL);
    }
    return rand_r(&seed); /* Expect: here */
}

int through_a_pointer_to_an_unset_seed(void)
{
    unsigned int seed;
    unsigned int *state = &seed;
    return rand_r(state); /* Expect: here */
}

int constant_stored_through_the_pointer(void)
{
    unsigned int seed;
    unsigned int *state = &seed;
    *state = 7;
    return rand_r(state); /* Expect: here */
}
