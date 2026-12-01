/*
 * Rule: STR31-C
 * Source: synthetic (control for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=1
 *
 * A macro by an enumeration constant's name expands to a write of the
 * source between the test and the copy.
 */

#include <stdio.h>
#include <string.h>

enum { STATUS_OK };
#define STATUS_OK (src = big, 0)

static const char big[64] = "a string far longer than sixteen bytes";

int enumerator_redefined_as_a_macro(const char *src)
{
    char dst[16];
    int rc;
    if (strlen(src) >= sizeof dst)
        return -1;
    rc = STATUS_OK;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
    return rc;
}
