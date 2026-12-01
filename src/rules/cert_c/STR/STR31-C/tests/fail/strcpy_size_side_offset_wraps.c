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

void size_side_offset_wraps(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) >= sizeof(dst) - 20)
        return;
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}
