/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of pass/char_copied_into_a_char.c)
 * Status: FAIL - a compound assignment into a char computes in int, so the
 *   character operand is converted first and a negative one sign-extends:
 *   with h == 100 and *s == '\xff', h /= *s leaves -100, not 0.
 */
char divide(const char *s) {
    char h = 100;
    h /= *s; /* Expect: here */
    return h;
}

char shift(const char *s) {
    char h = 1;
    h >>= *s; /* Expect: here */
    return h;
}

char add(const char *s) {
    char h = 0;
    h += *s; /* Expect: here */
    return h;
}
