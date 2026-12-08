/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: FAIL - a left shift of a 64-bit signed value known from its
 *         initializer moves it past the type's largest value
 * Settings: data_model=lp64
 *
 * `long` and `int64_t` are 64 bits wide under LP64. Each
 * shifted value's least value times two to the least amount is above
 * LONG_MAX, so every shift below overflows, whatever else the function does.
 */

#include <stdint.h>

long compound_shift(void) {
    long x = 3;
    x <<= 62;
    return x;
}

long returned_shift(void) {
    long x = 3;
    return x << 62;
}

long into_the_sign_bit(void) {
    long x = 2;
    return x << 62;
}

long by_sixty_one(void) {
    long x = 4;
    return x << 61;
}

int64_t exact_width(void) {
    int64_t x = 5;
    x <<= 61;
    return x;
}

int64_t one_past(void) {
    int64_t one = 1;
    return one << 63;
}
