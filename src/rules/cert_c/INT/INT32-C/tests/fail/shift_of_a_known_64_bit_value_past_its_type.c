/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a left shift of a signed value known from its initializer
 *         moves it past the 64-bit type's largest or least value
 * Settings: data_model=lp64
 * Expect: count=8
 *
 * `long` and `int64_t` are 64 bits wide under LP64. Each positive shifted
 * value's least value times two to the least amount is above LONG_MAX, and
 * each negative one's greatest value so shifted is below LONG_MIN, so every
 * shift below overflows, whatever else the function does.
 */

#include <stdint.h>

long compound_shift(void) {
    long x = 3;
    x <<= 62; /* Expect: here */
    return x;
}

long returned_shift(void) {
    long x = 3;
    return x << 62; /* Expect: here */
}

long into_the_sign_bit(void) {
    long x = 2;
    return x << 62; /* Expect: here */
}

long by_sixty_one(void) {
    long x = 4;
    return x << 61; /* Expect: here */
}

int64_t exact_width(void) {
    int64_t x = 5;
    x <<= 61; /* Expect: here */
    return x;
}

int64_t one_past(void) {
    int64_t one = 1;
    return one << 63; /* Expect: here */
}

int negative_compound_int(void) {
    int x = -3;
    x <<= 62; /* Expect: here */
    return x;
}

long negative_compound_long(void) {
    long x = -3;
    x <<= 62; /* Expect: here */
    return x;
}
