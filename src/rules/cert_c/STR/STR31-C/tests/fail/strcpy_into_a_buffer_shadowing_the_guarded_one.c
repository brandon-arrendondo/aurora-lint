/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=1
 *
 * The guard measures the outer buffer; the copy writes an inner one of the same name.
 */

#include <stdio.h>
#include <string.h>

void inner_buffer_shadows_the_guarded_one(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst)) {
        char dst[4];
        strcpy(dst, src); /* Expect: here */
        puts(dst);
    }
    puts(dst);
}
