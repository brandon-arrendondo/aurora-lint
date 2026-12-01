/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=3
 *
 * A macro the file defines under a standard noreturn name, an enumeration
 * constant or a standard constant is whatever it expands to: a stub that
 * returns, or a write to the source between the test and the copy.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void stub_exit(int code);
#define exit(c) stub_exit(c)

enum { STATUS_OK };
#define STATUS_OK (src = big, 0)

#undef ERANGE
#define ERANGE (src = big, 34)

static const char big[64] = "a string far longer than sixteen bytes";

void rejection_calls_an_exit_macro(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        exit(1);
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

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

int standard_constant_redefined_as_a_macro(const char *src)
{
    char dst[16];
    int rc;
    if (strlen(src) >= sizeof dst)
        return -1;
    rc = ERANGE;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
    return rc;
}
