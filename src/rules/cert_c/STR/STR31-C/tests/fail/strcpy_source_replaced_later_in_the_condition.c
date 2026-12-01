/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * A later conjunct of the guard itself changes the source.
 */

#include <stdio.h>
#include <string.h>

void source_replaced_later_in_the_condition(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) < sizeof dst && (src = other) != 0)
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}
