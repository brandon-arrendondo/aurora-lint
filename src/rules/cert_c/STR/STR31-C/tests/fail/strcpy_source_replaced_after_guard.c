/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=1
 *
 * The source is reassigned between the length test and the copy.
 */

#include <stdio.h>
#include <string.h>

void source_replaced_after_guard(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof(dst))
        return;
    src = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
