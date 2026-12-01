/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * A macro named like a type replaces the source.
 */

#include <stdio.h>
#include <string.h>

#define src_t src = big; (void)

static const char big[64] = "a string far longer than sixteen bytes";

void source_replaced_by_a_macro_named_like_a_type(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    src_t x;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
