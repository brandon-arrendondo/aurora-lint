/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * An inline asm "memory" clobber may write the source buffer.
 */

#include <stdio.h>
#include <string.h>

void source_buffer_under_an_asm_memory_clobber(char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    __asm__ volatile("" ::: "memory");
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
