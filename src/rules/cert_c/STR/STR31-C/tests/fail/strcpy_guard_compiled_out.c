/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The only guard is in an arm no build compiles.
 */

#include <stdio.h>
#include <string.h>

void guard_compiled_out(void)
{
    char data[512] = "x";
    char dst[16];
#if 0
    if (strlen(data) >= sizeof dst)
        return;
#endif
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}
