/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source pointer is moved by a compound assignment through a macro.
 */

#include <stdio.h>
#include <string.h>

#define SOURCE_NAME src

void source_moved_by_a_macro_compound_assignment(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    SOURCE_NAME -= 8;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
