/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - joined bytes may exceed a 16-bit int
 * Settings: data_model=iso
 *
 * Under ISO C's widths alone int may be 16 bits, and two bytes joined into
 * a value up to 65535 do not fit it, so the sum is not proven to stay in
 * int.
 */
#include <stdlib.h>

void *summed(const unsigned char *p) { return malloc(p[0] * 256 + p[1] + 1); } /* Expect: here */
