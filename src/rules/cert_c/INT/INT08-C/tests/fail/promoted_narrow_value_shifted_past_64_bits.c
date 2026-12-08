/*
 * Rule: INT08-C
 * Source: synthetic
 * Status: FAIL - a narrow value known from its initializer, promoted to
 *         `int` and shifted so far that its least result is past 2^63
 * Settings: data_model=lp64
 *
 * Each least value times two to the shift amount is far past INT_MAX.
 */

int unsigned_char_shift(void) {
    unsigned char c = 3;
    return c << 62;
}

int short_shift(void) {
    short s = 2;
    return s << 62;
}

int char_shift(void) {
    char c = 1;
    return c << 63;
}
