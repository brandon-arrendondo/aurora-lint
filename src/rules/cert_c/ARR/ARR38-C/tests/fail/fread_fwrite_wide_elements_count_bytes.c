/*
 * Rule: ARR38-C
 * Source: generic reduction
 * Status: FAIL - Should trigger ARR38-C violation
 *
 * The count is sizeof(buffer), a byte count, but each element is wider than
 * a byte (or may be, as wchar_t may), so the call transfers past the end of
 * the buffer. A variable holding the element size does not change that.
 */

#include <stddef.h>
#include <stdio.h>

void read_ints(FILE *f) {
    int buf[16];
    wchar_t wide[16];
    const size_t elem = sizeof(int);

    fread(buf, sizeof(int), sizeof(buf), f); /* Expect: here */
    fread(buf, elem, sizeof(buf), f); /* Expect: here */
    fread(wide, sizeof(wide[0]), sizeof(wide), f); /* Expect: here */
    fwrite(buf, sizeof buf[0], sizeof(buf), f); /* Expect: here */
}
