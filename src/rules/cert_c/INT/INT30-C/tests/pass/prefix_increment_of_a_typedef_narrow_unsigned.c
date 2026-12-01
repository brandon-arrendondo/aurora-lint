/*
 * Rule: INT30-C
 * Source: regression
 * Status: PASS - an increment of an unsigned type narrower than int is done in int and stored back by conversion
 *
 * `u8` is this file's typedef of `unsigned char`. `++c` at 255 computes 256
 * in int, which cannot wrap, and stores it back converted to `unsigned
 * char`, which is defined (C11 6.3.1.3p2): no unsigned arithmetic wraps.
 */
typedef unsigned char u8;

u8 next(u8 c)
{
    c = 255;
    ++c;
    return c;
}
