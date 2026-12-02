/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - a drand48-family draw with no seeding of that family, or a constant seed
 * Settings: posix_version=2008
 * Expect: count=7
 *
 * lrand48, drand48 and mrand48 draw from a state only srand48, seed48 or
 * lcong48 seed; srand seeds rand and does not count. A seeding call with a
 * constant is reported where it seeds. erand48, nrand48 and jrand48 draw
 * from the array they are given, judged by what it holds.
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

long constant_srand48(void)
{
    srand48(1234); /* Expect: here */
    return mrand48();
}

long constant_seed48(void)
{
    unsigned short state[3] = {1, 2, 3};
    seed48(state); /* Expect: here */
    return lrand48();
}

long array_initialized_with_constants(void)
{
    unsigned short xsubi[3] = {0x330e, 0xabcd, 0x1234};
    return nrand48(xsubi); /* Expect: here */
}

double array_never_set(void)
{
    unsigned short xsubi[3];
    return erand48(xsubi); /* Expect: here */
}

long elements_assigned_constants(void)
{
    unsigned short xsubi[3];
    xsubi[0] = 1;
    xsubi[1] = 2;
    xsubi[2] = 3;
    return jrand48(xsubi); /* Expect: here */
}
