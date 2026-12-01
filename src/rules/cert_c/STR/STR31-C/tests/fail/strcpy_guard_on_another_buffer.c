/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=1
 *
 * The length is tested against a buffer the copy does not write.
 */

#include <stdio.h>
#include <string.h>

void guard_on_another_buffer(void)
{
    char data[512] = "x";
    char dst[16];
    char other[600];
    if (strlen(data) < sizeof(other))
        strcpy(dst, data); /* Expect: here */
    puts(dst);
    puts(other);
}
