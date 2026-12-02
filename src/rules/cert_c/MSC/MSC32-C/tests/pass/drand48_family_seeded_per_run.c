/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: PASS - drand48-family generators seeded from the clock
 * Settings: posix_version=2008
 */
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

long seeded_by_srand48(void)
{
    srand48((long)time(NULL));
    return lrand48() + mrand48();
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
