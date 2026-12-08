/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - a left shift of a 64-bit signed value known from its
 *         initializer that stays within the type
 * Settings: data_model=lp64
 *
 * `3 << 61` is below LONG_MAX under LP64.
 */

long below_the_top(void) {
    long x = 3;
    return x << 61;
}
