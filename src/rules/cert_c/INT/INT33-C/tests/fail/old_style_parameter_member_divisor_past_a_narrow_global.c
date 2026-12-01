/*
 * Rule: INT33-C
 * Source: regression
 * Status: FAIL - `p->len + 129` can be zero for the old-style parameter p, whose member is 32 bits wide
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6): there `p` is a
 * `struct wide *`, and it hides the file-scope `struct decoy *p`. Read
 * through the global, `len` would be an `int8_t`, `p->len + 129` would be
 * at least 1, and the division would be proven safe.
 */
#include <stdint.h>

struct decoy { int8_t len; };
struct wide { int32_t len; };
struct decoy *p;

int ratio(p)
struct wide *p;
{
    return 1000 / (p->len + 129);
}
