/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=1
 *
 * The test allows strlen(src) == sizeof(dst), one byte more than fits.
 */

#include <stdio.h>
#include <string.h>

void off_by_one(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) <= sizeof(dst))
        strcpy(dst, data); /* Expect: here */
    puts(dst);
}
