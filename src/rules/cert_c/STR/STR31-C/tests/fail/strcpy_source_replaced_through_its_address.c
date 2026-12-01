/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source pointer is replaced through an alias of its address.
 */

#include <stdio.h>
#include <string.h>

void source_replaced_through_its_address(const char *src, const char *other)
{
    const char **alias = &src;
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    *alias = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
