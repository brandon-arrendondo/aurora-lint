/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The rejecting arm leaves only when STRICT is defined.
 */

#include <stdio.h>
#include <string.h>

static const char big[64] = "a string far longer than sixteen bytes";

void rejection_that_leaves_in_one_configuration(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        src = big;
#ifdef STRICT
        return;
#endif
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
