/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - drand48-family draws that no seeding call of the family reaches
 * Settings: posix_version=2008
 * Expect: count=3
 *
 * lrand48, drand48 and mrand48 draw from a state only srand48, seed48 or
 * lcong48 seed; srand seeds rand and does not count. A seeding call compiled
 * only under a preprocessor arm leaves the draw unseeded in every build
 * without that arm.
 */
#include <stdlib.h>
#include <time.h>

long no_seed(void)
{
    return lrand48(); /* Expect: here */
}

double srand_seeds_another_generator(void)
{
    srand((unsigned int)time(NULL));
    return drand48(); /* Expect: here */
}

long seeded_only_in_one_configuration(void)
{
#ifdef SEED_FROM_CLOCK
    srand48((long)time(NULL));
#endif
    return mrand48(); /* Expect: here */
}
