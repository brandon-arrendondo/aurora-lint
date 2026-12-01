/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * A goto reaches the copy without evaluating the guard.
 */

#include <stdio.h>
#include <string.h>

void goto_into_the_guarded_branch(int k)
{
    char data[512] = "x";
    char dst[16];
    if (k)
        goto copy;
    if (strlen(data) < sizeof dst) {
copy:
        strcpy(dst, data); /* Expect: here */
    }
    puts(dst);
}
