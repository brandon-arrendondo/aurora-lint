/*
 * Rule: STR34-C
 * Source: synthetic (reduced from real-world false positives)
 * Status: PASS - `&end` and `&base[i]` take an address; no character is read
 *   or widened, so there is no `*end` or `*base` conversion to report.
 */
#include <stdlib.h>
#include <string.h>

long parse_number(const char *s) {
    char *end;
    long v = strtol(s, &end, 10);
    return v;
}

char *end_of(char *base) {
    char *nul;
    nul = &base[strlen(base)];
    return nul;
}
