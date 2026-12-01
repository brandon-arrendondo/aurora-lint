/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source pointer is replaced through a macro that names it.
 */

#include <stdio.h>
#include <string.h>

#define SOURCE_ALIAS src

void source_replaced_through_a_macro_alias(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    SOURCE_ALIAS = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
