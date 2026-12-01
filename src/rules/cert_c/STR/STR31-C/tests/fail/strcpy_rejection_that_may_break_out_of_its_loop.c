/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The rejecting arm may break out of its loop to the copy.
 */

#include <stdio.h>
#include <string.h>

static const char big[64] = "a string far longer than sixteen bytes";

void rejection_that_may_break_out_of_its_loop(const char *src, int k)
{
    char dst[16];
    for (;;) {
        if (strlen(src) >= sizeof dst) {
            src = big;
            if (k)
                break;
            return;
        }
        break;
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void exit(int);
