/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * Subtracting more than the declared length wraps in size_t, so the test admits any source.
 */

#include <stdio.h>
#include <string.h>

void length_side_subtraction_wraps(const char *src)
{
    char dst[16];
    if (strlen(src) - 1 < sizeof dst - 1)
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}
