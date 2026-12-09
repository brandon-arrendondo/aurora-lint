/*
 * Rule: INT08-C
 * Source: synthetic
 * Status: FAIL - a narrow value known from its initializer, promoted to
 *         `int` and shifted so far that its result leaves 64 bits
 * Settings: data_model=lp64
 * Expect: count=5
 *
 * Each least value times two to the shift amount is far past INT_MAX, and
 * each negative value's greatest times two to the shift amount is far
 * below INT_MIN.
 */

int unsigned_char_shift(void) {
    unsigned char c = 3;
    return c << 62; /* Expect: here */
}

int short_shift(void) {
    short s = 2;
    return s << 62; /* Expect: here */
}

int char_shift(void) {
    char c = 1;
    return c << 63; /* Expect: here */
}

int negative_char_shift(void) {
    char c = -3;
    return c << 62; /* Expect: here */
}

int negative_short_shift(void) {
    short s = -5;
    return s << 61; /* Expect: here */
}
