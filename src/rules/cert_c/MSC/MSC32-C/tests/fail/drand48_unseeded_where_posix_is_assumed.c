/*
 * Rule: MSC32-C
 * Source: synthetic
 * Status: FAIL - an unseeded drand48 draw, read only where POSIX holds
 * Expect: default=violation strict=clean pedantic=clean
 *
 * The drand48 family is an XSI generator. With no POSIX edition declared the
 * default preset assumes POSIX and reports the unseeded draw; strict and
 * pedantic credit no generator the project has not declared.
 */
#include <stdlib.h>

double no_seed(void)
{
    return drand48(); /* Expect: here */
}
