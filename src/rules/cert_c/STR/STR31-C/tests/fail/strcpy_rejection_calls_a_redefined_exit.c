/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The rejecting arm calls a function the file defines as exit, which
 * returns.
 */

#include <stdio.h>
#include <string.h>

void exit(int);

void rejection_calls_a_redefined_exit(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        exit(1);
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void exit(int code) { (void)code; }
