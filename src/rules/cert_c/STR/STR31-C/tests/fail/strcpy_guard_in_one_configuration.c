/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * The build without CHECK_LEN has no guard (ADR-0010).
 */

#include <stdio.h>
#include <string.h>

void guard_in_one_configuration(void)
{
    char data[512] = "x";
    char dst[16];
#ifdef CHECK_LEN
    if (strlen(data) >= sizeof dst)
        return;
#endif
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}
