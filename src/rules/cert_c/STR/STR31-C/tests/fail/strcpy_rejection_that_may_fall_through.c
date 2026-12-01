/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The rejecting arm writes the source and may fall through to the copy.
 */

#include <stdio.h>
#include <string.h>

static const char big[64] = "a string far longer than sixteen bytes";

void rejection_that_may_fall_through(const char *src, int k)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        src = big;
        if (k)
            return;
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
