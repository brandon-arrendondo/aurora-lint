/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - rand_r draws from a seed set from the clock, or one this function cannot judge
 * Settings: posix_version=2008
 *
 * A seed initialized or assigned from the clock differs between runs, on
 * every path and whichever write comes last. A seed whose address goes to
 * another function, or that the caller passes in, is not judged here, nor
 * is a pointer whose target is not a known local; a draw after the first
 * in a loop draws from the state the first one left.
 */
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

void fill_seed(unsigned int *seed);

int initialized_from_the_clock(void)
{
    unsigned int seed = (unsigned int)time(NULL);
    return rand_r(&seed);
}

int assigned_from_the_clock(void)
{
    unsigned int seed;
    seed = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    return rand_r(&seed);
}

int seeded_by_another_function(void)
{
    unsigned int seed;
    fill_seed(&seed);
    return rand_r(&seed);
}

int seed_from_the_caller(unsigned int *seed)
{
    return rand_r(seed);
}

int drawn_in_a_loop(void)
{
    unsigned int seed = (unsigned int)time(NULL);
    int sum = 0;
    for (int i = 0; i < 4; i++) {
        sum += rand_r(&seed);
    }
    return sum;
}

int clock_assigned_last(void)
{
    unsigned int seed = 42;
    seed = (unsigned int)time(NULL);
    return rand_r(&seed);
}

int clock_on_every_path(int fresh)
{
    unsigned int seed;
    if (fresh) {
        seed = (unsigned int)time(NULL);
    } else {
        seed = (unsigned int)getpid();
    }
    return rand_r(&seed);
}

int static_seed_set_before_each_draw(void)
{
    static unsigned int seed;
    seed = (unsigned int)time(NULL);
    return rand_r(&seed);
}

int clock_stored_through_the_pointer(void)
{
    unsigned int seed;
    unsigned int *state = &seed;
    *state = (unsigned int)time(NULL);
    return rand_r(state);
}

int pointer_to_an_unknown_object(void)
{
    unsigned int *state = (unsigned int *)0x20000000u;
    return rand_r(state);
}
