/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * An array parameter declared in an old-style definition is a pointer, so sizeof measures the pointer.
 */

#include <stdio.h>
#include <string.h>

void old_style_array_parameter(dst, src)
char dst[16];
const char *src;
{
    if (strlen(src) < sizeof(dst))
        strcpy(dst, src); /* Expect: here */
}
