/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * A macro in type position replaces the source.
 */

#include <stdio.h>
#include <string.h>

#define T src = big; (void)

static const char big[64] = "a string far longer than sixteen bytes";

void source_replaced_by_a_macro_in_type_position(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    T x;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
