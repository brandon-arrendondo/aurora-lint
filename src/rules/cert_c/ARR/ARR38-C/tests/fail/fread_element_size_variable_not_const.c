/*
 * Rule: ARR38-C
 * Source: generic reduction
 * Status: FAIL - Should trigger ARR38-C violation
 *
 * A variable initialized to 1 is not one byte at the call when it is assigned
 * a wider size before it, unconditionally or on some path: the count,
 * sizeof(buf), is then a byte count read as a count of int elements.
 */

#include <stdio.h>

void read_reassigned(FILE *f, int wide) {
    int buf[16];
    size_t es = 1;
    es = sizeof(int);
    fread(buf, es, sizeof(buf), f); /* Expect: here */
}

void read_conditionally(FILE *f, int wide) {
    int buf[16];
    size_t es = 1;
    if (wide) {
        es = sizeof(int);
    }
    fread(buf, es, sizeof(buf), f); /* Expect: here */
}
