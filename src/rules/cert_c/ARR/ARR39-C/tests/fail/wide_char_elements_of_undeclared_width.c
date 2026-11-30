/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: FAIL - Should trigger ARR39-C violation
 * Expect: count=1
 *
 * How wide a wchar_t is, the data model does not say unless wchar_t_bits
 * is declared. With the width undeclared it is read at the floor: at every
 * conforming width wider than a byte the array steps by sizeof(wchar_t), so
 * a count already scaled by sizeof(wchar_t) scales twice, and the finding is
 * made. pass/wide_char_elements_one_byte_wide.c declares a one-byte wchar_t.
 */

#include <wchar.h>

void wcs_scale(void) {
    wchar_t buffer[100];
    wchar_t *pos;
    size_t len = 10;

    pos = buffer + (len * sizeof(wchar_t)); /* Expect: here */
    *pos = L'X';
}
