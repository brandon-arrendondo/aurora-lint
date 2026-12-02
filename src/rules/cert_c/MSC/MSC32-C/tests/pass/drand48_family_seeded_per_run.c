/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - drand48-family generators seeded from a value that differs between runs
 * Settings: posix_version=2008
 *
 * A seeding call in another function of the file credits a draw: seeding
 * is not yet followed from the program's entry points, so an init function
 * main calls first is taken to run. A seed spelled by a macro whose
 * expansion does not fold, or by an object another file defines, is not a
 * constant.
 */
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define NOW ((long)time(NULL))
#define RUN_SEED() ((long)time(NULL) ^ (long)getpid())

extern long configured_seed;

static void init(void)
{
    srand48(NOW);
}

static long helper(void)
{
    return lrand48();
}

int main(void)
{
    init();
    return (int)(drand48() * (double)helper());
}

void reseed_from_a_function_like_macro(void)
{
    srand48(RUN_SEED());
}

void reseed_from_another_file(void)
{
    srand48(configured_seed);
}

double seeded_by_seed48(void)
{
    unsigned short state[3];
    state[0] = (unsigned short)time(NULL);
    state[1] = (unsigned short)getpid();
    state[2] = 0x330e;
    seed48(state);
    return drand48();
}

long array_set_from_the_clock(void)
{
    unsigned short xsubi[3];
    xsubi[0] = (unsigned short)time(NULL);
    xsubi[1] = (unsigned short)getpid();
    xsubi[2] = 7;
    return nrand48(xsubi) + jrand48(xsubi);
}
