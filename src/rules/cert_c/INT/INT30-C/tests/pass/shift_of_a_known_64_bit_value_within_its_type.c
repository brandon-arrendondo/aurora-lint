/*
 * Rule: INT30-C
 * Source: synthetic
 * Status: PASS - a left shift of a 64-bit unsigned value known from its
 *         initializer that stays within the type
 * Settings: data_model=lp64
 *
 * `3 << 62` and `1 << 63` are below 2^64 under LP64.
 */

#include <stdint.h>

unsigned long below_the_top(void) {
    unsigned long x = 3;
    return x << 62;
}

uint64_t into_the_top_bit(void) {
    uint64_t one = 1;
    return one << 63;
}
