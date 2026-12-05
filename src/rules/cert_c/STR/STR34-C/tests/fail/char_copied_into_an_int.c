/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of pass/char_copied_into_a_char.c)
 * Status: FAIL - the character is stored into an int without a cast to
 *   unsigned char, so a negative char value sign-extends.
 */
void widen(int *d, const char *s) {
    while ((*d++ = *s++)) /* Expect: here */
        ;
}

int widen_one(const char *s) {
    int c;
    c = *s; /* Expect: here */
    return c;
}
