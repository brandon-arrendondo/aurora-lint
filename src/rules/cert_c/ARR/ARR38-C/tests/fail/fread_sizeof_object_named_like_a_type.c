/*
 * Rule: ARR38-C
 * Source: generic reduction
 * Status: FAIL - Should trigger ARR38-C violation
 *
 * A local object hides the typedef name it shares, so sizeof(uint8_t) here is
 * the size of an int, not of one byte: the count sizeof(buf) is a byte count
 * read as a count of int elements.
 */

#include <stdint.h>
#include <stdio.h>

void read_hidden(FILE *f) {
    int buf[8];
    int uint8_t = 0;
    fread(buf, sizeof(uint8_t), sizeof(buf), f); /* Expect: here */
    (void)uint8_t;
}
