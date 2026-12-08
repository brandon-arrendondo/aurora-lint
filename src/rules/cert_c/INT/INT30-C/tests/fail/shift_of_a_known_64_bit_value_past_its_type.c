/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: FAIL - a left shift of a 64-bit unsigned value known from its
 *         initializer moves it past the type's largest value, so it wraps
 * Settings: data_model=lp64
 *
 * `unsigned long`, `unsigned long long` and `uint64_t` are 64 bits wide
 * under LP64. Each shifted value's least value times two to the least
 * amount is above 2^64 - 1, so every shift below wraps.
 */

#include <stdint.h>

unsigned long returned_shift(void) {
    unsigned long x = 7;
    return x << 62;
}

uint64_t compound_shift(void) {
    uint64_t x = 7;
    x <<= 62;
    return x;
}

unsigned long long hex_value_shift(void) {
    unsigned long long x = 0xF;
    return x << 61;
}

uint64_t odd_value_shift(void) {
    uint64_t x = 5;
    return x << 62;
}
