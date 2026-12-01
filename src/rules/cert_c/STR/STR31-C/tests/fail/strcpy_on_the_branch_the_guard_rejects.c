/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=1
 *
 * The copy runs only where the source is too long.
 */

#include <stdio.h>
#include <string.h>

void copy_on_the_long_branch(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst))
        puts("short");
    else
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}
