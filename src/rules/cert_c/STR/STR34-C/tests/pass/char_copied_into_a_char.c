/*
 * Rule: STR34-C
 * Source: synthetic (reduced from real-world false positives)
 * Status: PASS - a character stored into a character object is not converted
 *   to a larger integer type, so it cannot sign-extend.
 */
void copy(char *d, const char *s) {
    while ((*d++ = *s++))
        ;
}

void copy_one(char *d, const char *s) {
    char c = *s;
    *d = c;
}

void copy_index(char *d, const char *s, int n) {
    d[n] = *s;
}
