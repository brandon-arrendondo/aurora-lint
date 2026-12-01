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

void zero_length_array(void)
{
    char data[512] = "x";
    char dst[0];
    if (strlen(data) <= sizeof(dst) - 1)
        strcpy(dst, data); /* Expect: here */
    puts(dst);
}
