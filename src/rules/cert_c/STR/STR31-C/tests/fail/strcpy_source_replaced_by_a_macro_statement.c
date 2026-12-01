/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source pointer is replaced by a macro used as a statement.
 */

#include <stdio.h>
#include <string.h>

#define RESET_SOURCE (src = other)

void source_replaced_by_a_macro_statement(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    RESET_SOURCE;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
