/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The rejecting arm calls a macro the file defines as exit, a stub that
 * returns.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void stub_exit(int code);
#define exit(c) stub_exit(c)

void rejection_calls_an_exit_macro(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        exit(1);
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}
