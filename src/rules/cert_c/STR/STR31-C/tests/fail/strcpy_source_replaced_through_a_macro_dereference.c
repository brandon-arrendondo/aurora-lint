/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The source pointer is replaced through a macro that dereferences a
 * pointer to it.
 */

#include <stdio.h>
#include <string.h>

#define GLOBAL_SOURCE (*source_slot)

const char *global_source;
const char **source_slot = &global_source;

void source_replaced_through_a_macro_dereference(const char *other)
{
    char dst[16];
    if (strlen(global_source) >= sizeof dst)
        return;
    GLOBAL_SOURCE = other;
    strcpy(dst, global_source); /* Expect: here */
    puts(dst);
}
