/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: PASS - Should not trigger ARR39-C violation
 * Settings: data_model=lp64, wchar_t_bits=8
 *
 * A declared width decides exactly: a wchar_t of 8 bits is one byte, so the
 * array steps by one byte and a count scaled by sizeof(wchar_t) is a byte
 * count, scaled once.
 */

#include <wchar.h>

void wcs_scale(void) {
    wchar_t buffer[100];
    wchar_t *pos;
    size_t len = 10;

    pos = buffer + (len * sizeof(wchar_t));
    *pos = L'X';
}
