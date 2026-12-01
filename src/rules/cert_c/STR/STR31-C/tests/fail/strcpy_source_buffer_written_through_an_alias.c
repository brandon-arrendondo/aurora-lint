/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source buffer is lengthened through another pointer to it.
 */

#include <stdio.h>
#include <string.h>

void source_buffer_written_through_an_alias(char *src)
{
    char *alias = src;
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    alias[strlen(src)] = 'x';
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
