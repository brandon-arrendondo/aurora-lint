/*
 * Rule: ARR38-C
 * Source: generic reduction
 * Status: FAIL - Should trigger ARR38-C violation
 *
 * The element size is one byte in one preprocessor arm and an int in the
 * other. A configuration that compiles the wide arm reads sizeof(buf) ints
 * into a buffer of sizeof(buf) bytes, so the call is reported.
 */

#include <stdio.h>

void read_configured(FILE *f) {
    int buf[16];
#ifdef WIDE
    const size_t es = sizeof(int);
#else
    const size_t es = 1;
#endif
    size_t step;
#ifdef WIDE
    step = sizeof(int);
#else
    step = 1;
#endif
    fread(buf, es, sizeof(buf), f); /* Expect: here */
    fread(buf, step, sizeof(buf), f); /* Expect: here */
}

void read_element_configured(FILE *f) {
#ifdef WIDE
    int buf[16];
#else
    char buf[16];
#endif
    fread(buf, sizeof buf[0], sizeof(buf), f); /* Expect: here */
}
