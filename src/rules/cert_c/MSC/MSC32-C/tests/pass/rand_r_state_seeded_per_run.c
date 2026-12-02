/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - rand_r draws from a seed set from the clock, or one this function cannot judge
 * Settings: posix_version=2008
 *
 * A seed initialized or assigned from the clock differs between runs. A seed
 * whose address goes to another function, or that the caller passes in, is
 * not judged here; neither is a draw after the first in a loop.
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
