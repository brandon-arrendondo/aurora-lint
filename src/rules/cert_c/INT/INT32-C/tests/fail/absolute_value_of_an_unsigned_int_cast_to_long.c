/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - abs of an unsigned int through long receives INT_MIN
 * Settings: data_model=lp64
 * Expect: count=1
 *
 * On LP64 `(long)data` keeps every unsigned int, and abs then converts it
 * to int: 0x80000000u, the value 2147483648, does not fit, and on a
 * two's-complement implementation converts to INT_MIN (C11 6.3.1.3p3).
 * The cast to long holds the value only as far as the call.
 */
#include <stdlib.h>

void printIntLine(int);

void square_root_bound(unsigned int data)
{
    if (abs((long)data) <= 46340) /* Expect: here */
    {
        printIntLine(1);
    }
}
