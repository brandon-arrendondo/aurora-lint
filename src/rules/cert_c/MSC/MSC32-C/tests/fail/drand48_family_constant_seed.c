/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - a drand48-family seed or state array that holds only constants, or nothing
 * Settings: posix_version=2008
 * Expect: count=7
 *
 * A seeding call whose argument folds to an integer constant expression,
 * through a macro whose expansion folds, gives the same sequence on every
 * run, and is reported where it seeds. erand48, nrand48 and jrand48 draw
 * from the array they are given, judged by what it may hold there.
 */
#include <stdlib.h>

#define FIXED_SEED 1234L

long constant_srand48(void)
{
    srand48(1234); /* Expect: here */
    return mrand48();
}

long macro_constant_srand48(void)
{
    srand48(FIXED_SEED * 2); /* Expect: here */
    return lrand48();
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

long array_through_a_pointer(void)
{
    unsigned short xsubi[3] = {1, 2, 3};
    unsigned short *state = &xsubi[0];
    return nrand48(state); /* Expect: here */
}
