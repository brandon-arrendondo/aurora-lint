/*
 * Rule: INT33-C
 * Source: regression
 * Status: PASS - `p->len + 129` is at least 1 for the old-style parameter p, whose member is an int8_t
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6): there `p` is a
 * `struct narrow *`, and it hides the file-scope `struct decoy *p`, whose
 * `len` is 32 bits wide. Through the parameter, `len` is between -128 and
 * 127, so the divisor is never zero.
 */
#include <stdint.h>

struct decoy { int32_t len; };
struct narrow { int8_t len; };
struct decoy *p;

int ratio(p)
struct narrow *p;
{
    return 1000 / (p->len + 129);
}
