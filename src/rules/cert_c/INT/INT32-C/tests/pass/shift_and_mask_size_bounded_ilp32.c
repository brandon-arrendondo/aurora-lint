/*
 * Rule: INT32-C
 * Source: synthetic
 * Status: PASS - shift and mask results bounded below INT_MAX
 * Settings: data_model=ilp32
 *
 * With a 32-bit int, `n >> 24` lies in [-128, 255] whether the
 * implementation shifts a negative value arithmetically or logically, and
 * two bytes joined by `<< 8` and `|` or by `* 256` and `+` are at most
 * 65535. Adding one to any of them cannot reach INT_MAX, and `a << 4` on
 * a byte is at most 4080.
 */
#include <stdint.h>
#include <stdlib.h>

void *top_byte(int n) { return malloc((n >> 24) + 1); }

void *joined(const unsigned char *p) { return malloc((p[0] << 8 | p[1]) + 1); }

void *summed(const unsigned char *p) { return malloc(p[0] * 256 + p[1] + 1); }

void *masked(int n) { return malloc((n & 0xff) + 1); }

void *nibble_shift(uint8_t a) { return malloc(a << 4); }
