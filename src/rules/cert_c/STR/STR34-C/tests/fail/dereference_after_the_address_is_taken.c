/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of pass/address_of_a_char_pointer_is_not_a_read.c)
 * Status: FAIL - the character `*end` is widened to int without a cast to
 *   unsigned char; taking `&end` earlier does not change that.
 */
#include <stdlib.h>

int stop_char(const char *s) {
    char *end;
    (void)strtol(s, &end, 10);
    int c = *end; /* Expect: here */
    return c;
}
